"""CI isolation tests ensuring mcp_server never touches vault.db or crypto."""

from __future__ import annotations

import ast
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from mcp_server import server as mcp_srv

ROOT = Path(__file__).resolve().parent.parent
MCP_DIR = ROOT / "mcp_server"

# hashlib stays allowed so the server can compare a bearer-token digest.
# It must not gain encryption, key-derivation, or secret-storage imports.
FORBIDDEN_IMPORT_ROOTS = {
    "vault_api",
    "cryptography",
    "Crypto",
    "nacl",
    "argon2",
    "bcrypt",
    "hmac",
    "base64",
    "secrets",
}

FORBIDDEN_SUBSTRINGS = [
    "vault.db",
    "vault_secrets",
    "vault_meta",
    "ciphertext",
    "wrapped_dek",
    "passphrase",
    "real_value",
    "MASKBOX_VAULT_DB",
]


def test_mcp_server_has_zero_forbidden_imports() -> None:
    py_files = list(MCP_DIR.glob("*.py"))
    assert py_files, "Expected Python files in mcp_server/"
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in FORBIDDEN_IMPORT_ROOTS, (
                        f"Forbidden import '{alias.name}' in {path.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in FORBIDDEN_IMPORT_ROOTS, (
                    f"Forbidden import-from '{node.module}' in {path.name}"
                )


def test_mcp_server_has_zero_secret_references() -> None:
    py_files = list(MCP_DIR.glob("*.py"))
    for path in py_files:
        content = path.read_text(encoding="utf-8").lower()
        for bad in FORBIDDEN_SUBSTRINGS:
            assert bad.lower() not in content, (
                f"Forbidden reference '{bad}' found in {path.name}"
            )


def test_mcp_server_opens_aliases_db_strictly_readonly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "aliases.db"
    audit_path = tmp_path / "mcp_audit.jsonl"
    monkeypatch.setattr(mcp_srv, "AUDIT_LOG_PATH", audit_path)
    monkeypatch.setattr(mcp_srv, "ACCESS_FILE_PATH", tmp_path / "missing-access.json")

    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE aliases (
                token TEXT PRIMARY KEY,
                pack TEXT NOT NULL,
                safe_note TEXT NOT NULL,
                pronouns TEXT NOT NULL,
                style TEXT NOT NULL,
                ratio_label TEXT NOT NULL,
                variants_json TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        conn.execute(
            "INSERT INTO aliases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "[[LANDLORD]]",
                "housing",
                "Formal, brief; lease in March",
                "he/him",
                "formal",
                "PROPOSED_HIKE: +12%",
                json.dumps(["first", "full"]),
                json.dumps(["lease"]),
                None,
                now,
                now,
            ),
        )

    # Confirm writes raise OperationalError (readonly database)
    with mcp_srv.open_aliases_readonly(db_path) as ro_conn:
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute(
                "UPDATE aliases SET safe_note = 'tampered' WHERE token = '[[LANDLORD]]'"
            )

    # Confirm read works and records audit JSONL
    res = mcp_srv.query_get_alias("landlord", db_path=db_path)
    assert res["token"] == "[[LANDLORD]]"
    assert res["safe_note"] == "Formal, brief; lease in March"
    assert audit_path.exists()
    logged = json.loads(audit_path.read_text(encoding="utf-8").strip())
    assert logged["tool"] == "get_alias"
    assert logged["source"] == "mcp"


def test_mcp_server_filters_expired_ttl_and_enforces_pack_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "aliases.db"
    monkeypatch.setattr(mcp_srv, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(mcp_srv, "ACCESS_FILE_PATH", tmp_path / "missing-access.json")
    monkeypatch.setenv("MASKBOX_ALLOWED_PACKS", "work")

    now = datetime.now(timezone.utc)
    past = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    future = (now + timedelta(hours=48)).isoformat().replace("+00:00", "Z")
    now_iso = now.isoformat().replace("+00:00", "Z")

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
        rows = [
            ("[[BOSS]]", "work", "Likes bullet points", "she/her", "concise", "", "[]", "[]", future, now_iso, now_iso),
            ("[[BURNER]]", "work", "Expired offer", "", "neutral", "", "[]", "[]", past, now_iso, now_iso),
            ("[[MOM]]", "family", "Warm tone", "she/her", "warm", "", "[]", "[]", None, now_iso, now_iso),
        ]
        conn.executemany("INSERT INTO aliases VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)

    listed = mcp_srv.query_list_aliases(db_path=db_path)
    tokens = [a["token"] for a in listed["aliases"]]
    assert tokens == ["[[BOSS]]"]

    blocked = mcp_srv.query_get_alias("[[MOM]]", db_path=db_path)
    assert "error" in blocked
    blocked_pack = mcp_srv.query_list_aliases(pack="family", db_path=db_path)
    assert "error" in blocked_pack


def _seed_scoped_aliases(db_path: Path) -> None:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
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
        rows = [
            ("[[BOSS]]", "work", "Likes bullet points", "she/her", "concise", "", "[]", "[]", None, now, now),
            ("[[MOM]]", "family", "Warm tone", "she/her", "warm", "", "[]", "[]", None, now, now),
        ]
        conn.executemany("INSERT INTO aliases VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)


def test_mcp_token_scope_and_panic_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    db_path = tmp_path / "aliases.db"
    access_path = tmp_path / "mcp_access.json"
    monkeypatch.setattr(mcp_srv, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(mcp_srv, "ACCESS_FILE_PATH", access_path)
    monkeypatch.setenv("MASKBOX_ALLOWED_PACKS", "*")
    monkeypatch.setenv("MASKBOX_MCP_TOKEN", "mbx_work_token")
    _seed_scoped_aliases(db_path)

    work_hash = hashlib.sha256(b"mbx_work_token").hexdigest()
    access_path.write_text(
        json.dumps(
            {
                "locked": False,
                "tokens": [
                    {
                        "token_hash": work_hash,
                        "allowed_packs": "work",
                        "revoked": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    listed = mcp_srv.query_list_aliases(db_path=db_path)
    assert [a["token"] for a in listed["aliases"]] == ["[[BOSS]]"]
    assert "error" in mcp_srv.query_get_alias("[[MOM]]", db_path=db_path)

    # Panic revoke flips the manifest. The process still has the old env token.
    access_path.write_text(
        json.dumps(
            {
                "locked": True,
                "tokens": [
                    {
                        "token_hash": work_hash,
                        "allowed_packs": "work",
                        "revoked": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    locked = mcp_srv.query_get_alias("[[BOSS]]", db_path=db_path)
    assert "revoked" in locked["error"]


def test_propose_note_does_not_rewrite_alias_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "aliases.db"
    monkeypatch.setattr(mcp_srv, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(mcp_srv, "ACCESS_FILE_PATH", tmp_path / "missing-access.json")
    monkeypatch.delenv("MASKBOX_MCP_TOKEN", raising=False)
    _seed_scoped_aliases(db_path)

    queued = mcp_srv.query_propose_note(
        "[[BOSS]]",
        "Ask for written decisions after the Friday sync.",
        reason="tone drift",
        db_path=db_path,
    )
    assert queued["status"] == "pending_review"
    proposals = (tmp_path / "mcp_proposals.jsonl").read_text(encoding="utf-8")
    assert "Friday sync" in proposals

    with sqlite3.connect(str(db_path)) as conn:
        note = conn.execute("SELECT safe_note FROM aliases WHERE token='[[BOSS]]'").fetchone()[0]
    assert note == "Likes bullet points"


WIDGET_FORBIDDEN = [
    "fetch(",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "sendBeacon",
    "localStorage",
    "indexedDB",
    "<script src",
    "<link",
    "@import",
    "http://",
    "https://",
]


def test_widget_files_have_no_secret_references_or_network_access() -> None:
    widget_files = [p for p in MCP_DIR.iterdir() if p.suffix in {".html", ".js", ".css"}]
    assert widget_files, "Expected the ChatGPT widget in mcp_server/"
    for path in widget_files:
        content = path.read_text(encoding="utf-8")
        lowered = content.lower()
        for bad in FORBIDDEN_SUBSTRINGS:
            assert bad.lower() not in lowered, f"Forbidden reference '{bad}' found in {path.name}"
        # The widget only renders tool output: no network, no storage, no remote assets.
        for bad in WIDGET_FORBIDDEN:
            assert bad.lower() not in lowered, f"Widget {path.name} must not use '{bad}'"
        # Untrusted strings go in via textContent only.
        assert "innerHTML" not in content and "insertAdjacentHTML" not in content
