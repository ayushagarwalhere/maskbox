"""Tests for the ChatGPT app surface of mcp_server: new tools, widget resource, HTTP bearer scope."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import pytest
from mcp.client import Client

from mcp_server import server as mcp_srv

# Stand-ins for what the vault would hold. They are never written to aliases.db,
# so any appearance in MCP output means a leak path exists.
FAKE_SECRETS = ["Rajesh Verma", "+91 98765 43210", "rajesh.verma@example.com"]


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "aliases.db"
    monkeypatch.setattr(mcp_srv, "ALIASES_DB_PATH", db_path)
    monkeypatch.setattr(mcp_srv, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(mcp_srv, "ACCESS_FILE_PATH", tmp_path / "mcp_access.json")
    monkeypatch.setenv("MASKBOX_ALLOWED_PACKS", "*")
    monkeypatch.delenv("MASKBOX_MCP_TOKEN", raising=False)
    monkeypatch.setenv("MASKBOX_DASHBOARD_URL", "http://localhost:8000/")

    now = datetime.now(timezone.utc)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE aliases (
                token TEXT PRIMARY KEY, pack TEXT NOT NULL, safe_note TEXT NOT NULL,
                pronouns TEXT NOT NULL, style TEXT NOT NULL, ratio_label TEXT NOT NULL,
                variants_json TEXT NOT NULL, tags_json TEXT NOT NULL, expires_at TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            )
            """
        )
        n = _iso(now)
        conn.executemany(
            "INSERT INTO aliases VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [
                ("[[LANDLORD]]", "housing", "Formal, brief; lease ends March", "he/him", "formal",
                 "PROPOSED_HIKE: +12%", '["first","full"]', '["lease"]', None, n, n),
                ("[[BOSS]]", "work", "Likes bullet points", "she/her", "concise", "", "[]", "[]",
                 _iso(now + timedelta(days=2)), n, n),
                ("[[OLD_OFFER]]", "work", "Expired burner", "", "neutral", "", "[]", "[]",
                 _iso(now - timedelta(hours=1)), n, n),
            ],
        )
    return SimpleNamespace(db=db_path, tmp=tmp_path, access=tmp_path / "mcp_access.json")


def _write_access(path: Path, token: str, packs: str) -> None:
    path.write_text(
        json.dumps(
            {
                "locked": False,
                "tokens": [
                    {"token_hash": hashlib.sha256(token.encode()).hexdigest(),
                     "allowed_packs": packs, "revoked": False}
                ],
            }
        ),
        encoding="utf-8",
    )


def _assert_no_secrets(blob: str) -> None:
    for secret in FAKE_SECRETS:
        assert secret not in blob


def test_get_alias_context_returns_variants_and_hides_expired(env) -> None:
    res = mcp_srv.query_alias_context("landlord")
    alias = res["aliases"][0]
    assert alias["token"] == "[[LANDLORD]]"
    assert alias["usable_tokens"] == ["[[LANDLORD]]", "[[LANDLORD:first]]", "[[LANDLORD:full]]"]
    assert set(alias) == {
        "token", "pack", "safe_note", "pronouns", "style", "ratio_label",
        "variants", "tags", "expires_at", "usable_tokens",
    }
    assert "error" in mcp_srv.query_alias_context("[[OLD_OFFER]]")


def test_list_aliases_hides_expired_and_respects_bearer_scope(env) -> None:
    assert [a["token"] for a in mcp_srv.query_list_aliases()["aliases"]] == ["[[LANDLORD]]", "[[BOSS]]"]

    _write_access(env.access, "mbx_work", "work")
    # No token once tokens exist: denied.
    assert "error" in mcp_srv.query_list_aliases()

    ctx = SimpleNamespace(request_context=SimpleNamespace(
        request=SimpleNamespace(headers={"authorization": "Bearer mbx_work"})))
    mcp_srv._bind_request_token(ctx)
    try:
        assert [a["token"] for a in mcp_srv.query_list_aliases()["aliases"]] == ["[[BOSS]]"]
        assert "error" in mcp_srv.query_alias_context("[[LANDLORD]]")
        assert mcp_srv.query_draft_with_aliases("Hi [[LANDLORD]]")["unknown_tokens"] == ["[[LANDLORD]]"]
    finally:
        mcp_srv._REQUEST_TOKEN.set(None)

    bad = SimpleNamespace(request_context=SimpleNamespace(
        request=SimpleNamespace(headers={"authorization": "Bearer wrong"})))
    mcp_srv._bind_request_token(bad)
    try:
        assert "revoked" in mcp_srv.query_list_aliases()["error"]
    finally:
        mcp_srv._REQUEST_TOKEN.set(None)


def test_draft_with_aliases_guidance_and_fragment_only_link(env) -> None:
    guide = mcp_srv.query_draft_with_aliases()
    assert guide["available_tokens"] == ["[[BOSS]]", "[[LANDLORD]]"]
    assert "[[ALIAS]]" in guide["guidance"]

    draft = "Hi [[LANDLORD:first]], about the lease & rent? [[OLD_OFFER]] [[LANDLORD:nick]]"
    res = mcp_srv.query_draft_with_aliases(draft)
    assert res["tokens_used"] == ["[[LANDLORD:first]]"]
    assert res["unknown_tokens"] == ["[[OLD_OFFER]]", "[[LANDLORD:nick]]"]
    assert [a["token"] for a in res["aliases"]] == ["[[LANDLORD]]"]

    url = urlsplit(res["unmask_url"])
    assert url.query == ""
    assert url.path == "/"
    assert url.fragment.startswith("draft=")
    assert unquote(url.fragment[len("draft="):]) == draft
    assert "&" not in url.fragment  # dashboard splits the fragment on '&'


PII_CASES = [
    ("+91 98765 43210", "phone"),
    ("98765.43210", "phone"),
    ("+919876543210", "phone"),
    ("09876543210", "phone"),
    ("9876543210", "phone"),
    ("+1 415 555 0134", "phone"),
    ("+44 20 7946 0958", "phone"),
    ("(415) 555-0134", "phone"),
    ("4111 1111 1111 1111", "card"),
    ("5500-0000-0000-0004", "card"),
    ("4111 1111 1111 1112", "account_number"),  # fails Luhn, still scrubbed whole
    ("2345 6789 0123", "aadhaar"),
    ("2345-6789-0123", "aadhaar"),
    ("ABCDE1234F", "pan"),
    ("HDFC0001234", "ifsc"),
    ("rajesh@ybl", "upi"),
    ("rajesh.verma@okhdfcbank", "upi"),
    ("rajesh.verma@example.com", "email"),
    ("123-45-6789", "ssn"),
    ("DE89370400440532013000", "iban"),
    ("123456789012345", "account_number"),
    ("₹45,000", "currency"),
    ("KA01AB1234", "vehicle"),
    ("KA 01 AB 1234", "vehicle"),
    ("KA-01-AB-1234", "vehicle"),
    ("MH12DE1433", "vehicle"),
    ("DL3CAB1234", "vehicle"),
    ("KA05M1234", "vehicle"),
    ("22BH1234AA", "vehicle"),
]


def _digit_runs(raw: str) -> list[str]:
    import re

    return [d for d in re.findall(r"\d+", raw) if len(d) >= 3]


@pytest.mark.parametrize("value,kind", PII_CASES)
def test_privacy_check_catches_each_format_whole(env, value: str, kind: str) -> None:
    res = mcp_srv.query_privacy_check(f"Please note: {value}. Thanks")["privacy_check"]
    assert [f["kind"] for f in res["findings"]] == [kind]
    scrubbed = res["scrubbed_text"]
    assert scrubbed.startswith("Please note: [[TEMP_") and scrubbed.endswith("]]. Thanks")
    for run in _digit_runs(value):
        assert run not in scrubbed
    assert value not in json.dumps(res, ensure_ascii=False)


@pytest.mark.parametrize("text", ["KA01 is a code", "XY01AB1234 is not a plate", "the KA01AB form"])
def test_privacy_check_needs_a_whole_plate_with_a_real_state_code(env, text: str) -> None:
    res = mcp_srv.query_privacy_check(text)["privacy_check"]
    assert "vehicle" not in [f["kind"] for f in res["findings"]]


def test_privacy_check_mixed_text_leaves_no_digits_and_logs_metadata_only(env) -> None:
    values = [v for v, _ in PII_CASES]
    text = "Details: " + "; ".join(values) + "."
    res = mcp_srv.query_privacy_check(text)["privacy_check"]
    assert res["status"] == "flagged"
    assert "already sent to the chat" in res["note"]
    out = json.dumps(res, ensure_ascii=False)
    for v in values:
        assert v not in out
        for run in _digit_runs(v):
            assert run not in res["scrubbed_text"], run

    clean = mcp_srv.query_privacy_check("Meeting in room 1204 at 10:30 on 2026-01-15 about [[LANDLORD]].")
    assert clean["privacy_check"]["status"] == "clean"

    draft = "Hi [[LANDLORD:first]], secret plan: offer 5% on the 3rd. [[NOBODY]]"
    drafted = mcp_srv.query_draft_with_aliases(draft)
    mcp_srv.query_draft_with_aliases()

    audit = (env.tmp / "audit.jsonl").read_text(encoding="utf-8")
    assert "secret plan" not in audit and "draft=" not in audit and drafted["unmask_url"] not in audit
    assert "Details" not in audit and "TEMP_" not in audit
    # Timestamps hold short digit runs, so compare whole values and their joined digits.
    for v in values:
        assert v not in audit and json.dumps(v)[1:-1] not in audit
        digits = "".join(ch for ch in v if ch.isdigit())
        if len(digits) >= 7:
            assert digits not in audit, v
    events = [json.loads(line) for line in audit.splitlines()]
    pc = next(e for e in events if e["tool"] == "privacy_check")
    assert pc["args"] == {"text_chars": len(text)}
    assert pc["payload"]["counts"]["phone"] == 8 and pc["payload"]["counts"]["card"] == 2
    dw = [e for e in events if e["tool"] == "draft_with_aliases"]
    assert dw[0]["payload"] == {"mode": "check", "tokens_used": 1, "unknown_tokens": 1}
    assert dw[1]["payload"] == {"mode": "guidance", "available_tokens": 2}


def _run(coro):
    return asyncio.run(coro)


def test_mcp_protocol_tools_widget_and_no_secret_leak(env) -> None:
    server = mcp_srv.build_mcp_server()
    before = hashlib.sha256(env.db.read_bytes()).hexdigest()

    async def scenario():
        async with Client(server) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
            resources = (await client.list_resources()).resources
            read = await client.read_resource(mcp_srv.WIDGET_URI)
            calls = {
                "list_aliases": await client.call_tool("list_aliases", {}),
                "get_alias_context": await client.call_tool("get_alias_context", {"token": "LANDLORD"}),
                "draft_with_aliases": await client.call_tool("draft_with_aliases", {"draft": "Hi [[LANDLORD]]"}),
                "privacy_check": await client.call_tool("privacy_check", {"text": "mail a@b.co"}),
                "search_context": await client.call_tool("search_context", {"query": "lease"}),
                "list_packs": await client.call_tool("list_packs", {}),
                "propose_note": await client.call_tool(
                    "propose_note", {"token": "[[BOSS]]", "proposed_note": "Prefers Friday syncs"}),
            }
            return tools, resources, read, calls

    tools, resources, read, calls = _run(scenario())

    assert set(tools) == set(calls)
    for name, tool in tools.items():
        ann = tool.annotations
        assert ann is not None and ann.open_world_hint is False and ann.destructive_hint is False
        assert ann.read_only_hint is (name != "propose_note")
        assert tool.description
    for name in tools:
        meta = tools[name].meta
        assert meta["openai/toolInvocation/invoking"] and meta["openai/toolInvocation/invoked"]
        assert meta["ui"]["resourceUri"] == mcp_srv.WIDGET_URI
        assert meta["openai/outputTemplate"] == mcp_srv.WIDGET_URI

    [res] = resources
    assert res.uri == mcp_srv.WIDGET_URI and res.mime_type == "text/html;profile=mcp-app"
    [content] = read.contents
    assert content.mime_type == "text/html;profile=mcp-app"
    assert "<script>" in content.text and "Unmask in maskbox" in content.text
    assert content.meta["ui"]["csp"] == {"connectDomains": [], "resourceDomains": []}
    assert content.meta["openai/widgetCSP"]["connect_domains"] == []
    assert content.meta["openai/widgetDescription"]
    assert content.meta["ui"]["domain"] == "http://localhost:8000"
    assert content.meta["openai/widgetDomain"] == content.meta["ui"]["domain"]

    for name, result in calls.items():
        assert not result.is_error, name
        assert result.structured_content is not None, name
        _assert_no_secrets(json.dumps(result.structured_content, ensure_ascii=False))
        _assert_no_secrets("".join(getattr(c, "text", "") for c in result.content))
    assert calls["propose_note"].structured_content["status"] == "pending_review"

    # propose_note queued a suggestion but aliases.db is byte-for-byte unchanged.
    assert hashlib.sha256(env.db.read_bytes()).hexdigest() == before
    assert "Friday syncs" in (env.tmp / "mcp_proposals.jsonl").read_text(encoding="utf-8")


def test_audit_log_never_keeps_names_the_ai_typed(env) -> None:
    mcp_srv.query_search_context("Zorawar Kapoorqx")
    mcp_srv.query_alias_context("Zorawar Kapoorqx")
    audit = (env.tmp / "audit.jsonl").read_text(encoding="utf-8")
    assert "Zorawar" not in audit and "Kapoorqx" not in audit
    assert '"query_chars": 16' in audit and '"token_chars": 16' in audit
