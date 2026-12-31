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


def test_privacy_check_flags_pii_without_echoing_it(env) -> None:
    text = (
        "Call Rajesh on +1 415 555 0134 or mail rajesh.verma@example.com. "
        "Rent is ₹45,000, PAN ABCDE1234F, pay to rajesh@ybl."
    )
    res = mcp_srv.query_privacy_check(text)["privacy_check"]
    kinds = [f["kind"] for f in res["findings"]]
    assert kinds == ["email", "phone", "pan", "upi", "currency"]
    assert res["status"] == "flagged"
    assert "[[TEMP_EMAIL_1]]" in res["scrubbed_text"]
    assert "already sent to the chat" in res["note"]

    out = json.dumps(res, ensure_ascii=False)
    for raw in ["555 0134", "rajesh.verma@example.com", "ABCDE1234F", "rajesh@ybl", "45,000"]:
        assert raw not in out
    audit = (env.tmp / "audit.jsonl").read_text(encoding="utf-8")
    assert "0134" not in audit and "example.com" not in audit

    clean = mcp_srv.query_privacy_check("Draft a note to [[LANDLORD]] about the lease.")["privacy_check"]
    assert clean["status"] == "clean" and clean["findings"] == []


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
    for name in ["list_aliases", "get_alias_context", "draft_with_aliases", "privacy_check"]:
        meta = tools[name].meta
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

    for name, result in calls.items():
        assert not result.is_error, name
        assert result.structured_content is not None, name
        _assert_no_secrets(json.dumps(result.structured_content, ensure_ascii=False))
        _assert_no_secrets("".join(getattr(c, "text", "") for c in result.content))
    assert calls["propose_note"].structured_content["status"] == "pending_review"

    # propose_note queued a suggestion but aliases.db is byte-for-byte unchanged.
    assert hashlib.sha256(env.db.read_bytes()).hexdigest() == before
    assert "Friday syncs" in (env.tmp / "mcp_proposals.jsonl").read_text(encoding="utf-8")
