"""End-to-end API tests for maskbox dual-SQLite vault_api."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    vault_db = tmp_path / "vault.db"
    aliases_db = tmp_path / "aliases.db"
    audit_log = tmp_path / "mcp_audit.jsonl"
    access_file = tmp_path / "mcp_access.json"

    from vault_api import db as db_mod
    from vault_api import main as main_mod

    monkeypatch.setattr(db_mod, "VAULT_DB_PATH", vault_db)
    monkeypatch.setattr(db_mod, "ALIASES_DB_PATH", aliases_db)
    monkeypatch.setattr(db_mod, "AUDIT_LOG_PATH", audit_log)
    monkeypatch.setattr(db_mod, "ACCESS_FILE_PATH", access_file)
    monkeypatch.setattr(main_mod, "VAULT_DB_PATH", vault_db)
    monkeypatch.setattr(main_mod, "ALIASES_DB_PATH", aliases_db)
    monkeypatch.setattr(main_mod, "AUDIT_LOG_PATH", audit_log)
    monkeypatch.setattr(main_mod, "ACCESS_FILE_PATH", access_file)

    db_mod.init_databases()
    with TestClient(main_mod.app, headers={"X-Maskbox": "1"}) as c:
        yield c, vault_db, aliases_db, audit_log


def test_vault_setup_alias_split_and_aad_enforcement(client) -> None:
    c, vault_db, aliases_db, _ = client

    # Health check reports separate files
    health = c.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["isolation"]["separate_files"] is True
    assert health["vault_initialized"] is False

    # Setup vault header
    setup = c.post(
        "/api/vault/setup",
        json={
            "kdf_algo": "PBKDF2-SHA256",
            "kdf_iterations": 600_000,
            "kdf_salt_b64": "c2FsdA==",
            "wrapped_dek_b64": "d3JhcHBlZA==",
            "wrapped_dek_iv_b64": "aXY=",
        },
    )
    assert setup.status_code == 201

    # Bad AAD rejected
    bad = c.post(
        "/api/aliases",
        json={
            "token": "LANDLORD",
            "pack": "housing",
            "safe_note": "formal, brief",
            "ciphertext_b64": "Y2lwaGVy",
            "iv_b64": "aXY=",
            "aad": "[[OTHER]]:secret",
        },
    )
    assert bad.status_code == 400

    # Valid create stores ciphertext ONLY in vault.db and safe metadata ONLY in aliases.db
    ok = c.post(
        "/api/aliases",
        json={
            "token": "landlord",
            "pack": "housing",
            "safe_note": "formal, brief; lease expires March",
            "pronouns": "he/him",
            "style": "formal",
            "ratio_label": "HIKE: +12%",
            "variants": ["first", "full"],
            "tags": ["lease"],
            "ciphertext_b64": "U0VDUkVUX0NJUEhFUlRFWFQ=",
            "iv_b64": "MTJieXRlaXY=",
            "aad": "[[LANDLORD]]:secret",
        },
    )
    assert ok.status_code == 201
    assert ok.json()["token"] == "[[LANDLORD]]"

    # Inspect aliases.db directly: must have zero ciphertext columns or values
    with sqlite3.connect(str(aliases_db)) as aconn:
        cols = [r[1] for r in aconn.execute("PRAGMA table_info(aliases)").fetchall()]
        assert "ciphertext_b64" not in cols
        assert "iv_b64" not in cols
        row = aconn.execute("SELECT safe_note FROM aliases WHERE token='[[LANDLORD]]'").fetchone()
        assert row[0] == "formal, brief; lease expires March"

    # Inspect vault.db directly: must hold ciphertext only
    with sqlite3.connect(str(vault_db)) as vconn:
        row = vconn.execute("SELECT ciphertext_b64, aad FROM vault_secrets WHERE token='[[LANDLORD]]'").fetchone()
        assert row[0] == "U0VDUkVUX0NJUEhFUlRFWFQ="
        assert row[1] == "[[LANDLORD]]:secret"


def test_panic_revoke_and_proposed_note_workflow(client) -> None:
    c, _, _, _ = client
    c.post(
        "/api/vault/setup",
        json={
            "kdf_algo": "PBKDF2-SHA256",
            "kdf_iterations": 600_000,
            "kdf_salt_b64": "c2FsdA==",
            "wrapped_dek_b64": "d3JhcHBlZA==",
            "wrapped_dek_iv_b64": "aXY=",
        },
    )
    c.post(
        "/api/aliases",
        json={
            "token": "MANAGER",
            "pack": "work",
            "safe_note": "short emails",
            "ciphertext_b64": "YWJj",
            "iv_b64": "ZGVm",
            "aad": "[[MANAGER]]:secret",
        },
    )

    # Create token then panic revoke
    tok = c.post("/api/tokens", json={"label": "Cursor", "allowed_packs": "work"}).json()
    assert tok["token"].startswith("mbx_")
    revoked = c.post("/api/tokens/panic-revoke").json()
    assert revoked["revoked_count"] == 1
    assert c.get("/api/tokens").json()["tokens"][0]["revoked"] == 1

    # Proposed note approval updates safe_note cleanly
    prop = c.post(
        "/api/proposed",
        json={"token": "[[MANAGER]]", "proposed_note": "prefers bulleted weekly updates"},
    ).json()
    assert c.post(f"/api/proposed/{prop['id']}/approve").status_code == 200
    aliases = c.get("/api/aliases").json()["aliases"]
    assert aliases[0]["safe_note"] == "prefers bulleted weekly updates"

    # Backup export + preview audit
    backup = c.get("/api/backup/export")
    assert backup.status_code == 200
    assert backup.json()["format"] == "maskbox-e2ee-v1"

    preview = c.post("/api/audit/preview", json={"tool": "get_alias", "token": "MANAGER"})
    assert preview.status_code == 200
    assert preview.json()["payload"]["safe_note"] == "prefers bulleted weekly updates"
    assert len(c.get("/api/audit").json()["entries"]) == 1

    from vault_api import main as main_mod

    manifest = json.loads(main_mod.ACCESS_FILE_PATH.read_text(encoding="utf-8"))
    assert manifest["locked"] is True
    assert manifest["tokens"][0]["revoked"] is True
    assert "token_hash" in manifest["tokens"][0]
    assert "token" not in manifest["tokens"][0]


def test_edit_can_preserve_burner_expiry_and_ingest_proposal(client) -> None:
    from datetime import datetime, timedelta, timezone

    c, _, aliases_db, _ = client
    c.post(
        "/api/vault/setup",
        json={
            "kdf_algo": "PBKDF2-SHA256",
            "kdf_iterations": 600_000,
            "kdf_salt_b64": "c2FsdA==",
            "wrapped_dek_b64": "d3JhcHBlZA==",
            "wrapped_dek_iv_b64": "aXY=",
        },
    )
    created = c.post(
        "/api/aliases",
        json={
            "token": "OFFER_B",
            "pack": "job-hunt",
            "safe_note": "deadline Friday",
            "ttl_hours": 48,
            "ciphertext_b64": "YWJj",
            "iv_b64": "ZGVm",
            "aad": "[[OFFER_B]]:secret",
        },
    )
    assert created.status_code == 201
    original_expiry = created.json()["expires_at"]

    updated = c.put(
        "/api/aliases/OFFER_B",
        json={
            "token": "OFFER_B",
            "pack": "job-hunt",
            "safe_note": "deadline moved to Monday",
            "preserve_expiry": True,
            "ciphertext_b64": "YWJj",
            "iv_b64": "ZGVm",
            "aad": "[[OFFER_B]]:secret",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["expires_at"] == original_expiry
    assert updated.json()["safe_note"] == "deadline moved to Monday"

    from vault_api import main as main_mod

    proposal_path = main_mod.proposals_log_path()
    proposal_path.write_text(
        json.dumps(
            {
                "id": "abc123",
                "token": "[[OFFER_B]]",
                "proposed_note": "Keep the note free of exact compensation figures.",
                "reason": "lint",
                "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    pending = c.get("/api/proposed").json()["items"]
    assert len(pending) == 1
    assert pending[0]["source"] == "mcp:abc123"
    assert len(c.get("/api/proposed").json()["items"]) == 1

    # Expired rows are not required here; just confirm aliases.db stayed free of ciphertext.
    with sqlite3.connect(str(aliases_db)) as aconn:
        cols = [r[1] for r in aconn.execute("PRAGMA table_info(aliases)").fetchall()]
    assert "ciphertext_b64" not in cols
    assert original_expiry is not None
    expiry = datetime.fromisoformat(original_expiry.replace("Z", "+00:00"))
    assert expiry > datetime.now(timezone.utc) + timedelta(hours=24)


def test_dashboard_shell_service_worker_and_headers(client) -> None:
    c, *_ = client

    index = c.get("/")
    assert index.status_code == 200
    csp = index.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert index.headers["referrer-policy"] == "no-referrer"

    sw = c.get("/sw.js")
    assert sw.status_code == 200
    assert "javascript" in sw.headers["content-type"]
    assert "/api/" in sw.text  # API responses are excluded from the cache

    manifest = c.get("/static/manifest.json").json()
    assert manifest["start_url"] == "/" and manifest["icons"]


def test_mcp_config_lists_clients_and_http_endpoint(client, monkeypatch: pytest.MonkeyPatch) -> None:
    c, *_ = client
    data = c.get("/api/mcp/config").json()
    assert data["http_endpoint"].endswith("/mcp")
    for key in ("claude_desktop_config", "cursor_config"):
        env = data[key]["mcpServers"]["maskbox"]["env"]
        # The MCP side gets aliases.db only, never vault.db
        assert "MASKBOX_VAULT_DB" not in env
        assert not any("vault.db" in str(v) for v in env.values())

    monkeypatch.setenv("MASKBOX_MCP_PUBLIC_URL", "https://maskbox.example/mcp")
    assert c.get("/api/mcp/config").json()["http_endpoint"] == "https://maskbox.example/mcp"


def test_revoke_single_token_updates_access_manifest(client) -> None:
    c, *_ = client
    from vault_api import main as main_mod

    work = c.post("/api/tokens", json={"label": "Work", "allowed_packs": "work"}).json()
    home = c.post("/api/tokens", json={"label": "Home", "allowed_packs": "*"}).json()

    assert c.post(f"/api/tokens/{work['id']}/revoke").status_code == 200
    assert c.post("/api/tokens/nope/revoke").status_code == 404

    tokens = {t["id"]: t for t in c.get("/api/tokens").json()["tokens"]}
    assert tokens[work["id"]]["revoked"] and not tokens[home["id"]]["revoked"]

    manifest = json.loads(main_mod.ACCESS_FILE_PATH.read_text(encoding="utf-8"))
    assert manifest["locked"] is False  # one token still active
    assert [t["revoked"] for t in manifest["tokens"]].count(True) == 1

    c.post(f"/api/tokens/{home['id']}/revoke")
    manifest = json.loads(main_mod.ACCESS_FILE_PATH.read_text(encoding="utf-8"))
    assert manifest["locked"] is True  # nothing active left, so MCP is shut


def test_project_docs_route_only_serves_markdown_from_docs(client) -> None:
    c, *_ = client
    ok = c.get("/project-docs/DESIGN-NOTES.md")
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/plain")
    assert c.get("/project-docs/..%2FREADME.md").status_code == 404
    assert c.get("/project-docs/missing.md").status_code == 404


@pytest.mark.parametrize(
    "path",
    ["/api/vault/reset", "/api/tokens/panic-revoke", "/api/tokens/abc/revoke", "/api/audit/preview"],
)
def test_cross_site_writes_are_blocked(client, path: str) -> None:
    c, *_ = client
    from vault_api import main as main_mod

    with TestClient(main_mod.app) as bare:
        # A drive-by text/plain POST: no custom header, so it is refused before any work
        r = bare.post(path, content="x", headers={"Content-Type": "text/plain"})
        assert r.status_code == 403
        # Even with the header, a foreign Origin is refused
        r = bare.post(path, json={}, headers={"X-Maskbox": "1", "Origin": "https://evil.example"})
        assert r.status_code == 403
        r = bare.post(path, json={}, headers={"X-Maskbox": "1", "Origin": "null"})
        assert r.status_code == 403
        r = bare.delete("/api/audit")
        assert r.status_code == 403


def test_same_origin_writes_and_reads_still_work(client) -> None:
    c, *_ = client
    from vault_api import main as main_mod

    with TestClient(main_mod.app) as bare:
        assert bare.get("/api/vault/meta").status_code == 200  # reads need no header
        ok = bare.post(
            "/api/tokens",
            json={"label": "x"},
            headers={"X-Maskbox": "1", "Origin": "http://testserver"},
        )
        assert ok.status_code == 201


ARGON = {"kdf_algo": "argon2id", "kdf_iterations": 3, "kdf_memory_kib": 65536, "kdf_parallelism": 1}
LEGACY_META = {
    "kdf_algo": "PBKDF2-SHA256",
    "kdf_iterations": 600_000,
    "kdf_salt_b64": "c2FsdA==",
    "wrapped_dek_b64": "d3JhcHBlZA==",
    "wrapped_dek_iv_b64": "aXY=",
    "recovery_salt_b64": "cnNhbHQ=",
    "recovery_wrapped_dek_b64": "cndyYXA=",
    "recovery_wrapped_dek_iv_b64": "cml2",
}


def test_kdf_params_stored_per_wrap_and_legacy_upgrade(client, monkeypatch: pytest.MonkeyPatch) -> None:
    c, vault_db, *_ = client
    monkeypatch.delenv("MASKBOX_ALLOW_TEST_KDF", raising=False)

    # An old backup (PBKDF2, no per-wrap fields) still restores.
    bundle = {"format": "maskbox-e2ee-v1", "vault_meta": LEGACY_META, "aliases": []}
    assert c.post("/api/backup/import", json=bundle).status_code == 200
    meta = c.get("/api/vault/meta").json()
    assert meta["kdf_algo"] == "PBKDF2-SHA256" and meta["recovery_kdf_algo"] is None

    # Below the OWASP floor is refused, without the test flag.
    weak = {**ARGON, "kdf_memory_kib": 1024, "kdf_salt_b64": "bg==", "wrapped_dek_b64": "bg==", "wrapped_dek_iv_b64": "bg=="}
    assert c.put("/api/vault/passphrase", json=weak).status_code == 422
    assert c.put("/api/vault/passphrase", json={**weak, "kdf_algo": "scrypt"}).status_code == 422

    # Upgrading the passphrase wrap pins the old recovery KDF next to it.
    up = {**ARGON, "kdf_salt_b64": "bmV3", "wrapped_dek_b64": "bmV3", "wrapped_dek_iv_b64": "bmV3"}
    assert c.put("/api/vault/passphrase", json=up).status_code == 200
    meta = c.get("/api/vault/meta").json()
    assert meta["kdf_algo"] == "argon2id" and meta["kdf_memory_kib"] == 65536
    assert meta["recovery_kdf_algo"] == "PBKDF2-SHA256" and meta["recovery_kdf_iterations"] == 600_000
    assert meta["recovery_wrapped_dek_b64"] == "cndyYXA="

    # Then the recovery wrap moves too.
    rec = {f"recovery_{k}": v for k, v in ARGON.items()}
    rec.update(recovery_salt_b64="cjI=", recovery_wrapped_dek_b64="cjI=", recovery_wrapped_dek_iv_b64="cjI=")
    assert c.put("/api/vault/recovery", json=rec).status_code == 200
    exported = c.get("/api/backup/export").json()["vault_meta"]
    assert exported["recovery_kdf_algo"] == "argon2id" and exported["recovery_wrapped_dek_b64"] == "cjI="
    assert exported["kdf_salt_b64"] == "bmV3"

    # The new-format backup round-trips, and the tiny test params pass only with the flag.
    c.post("/api/vault/reset")
    assert c.post("/api/backup/import", json={**bundle, "vault_meta": {**exported}}).status_code == 200
    tiny = {**LEGACY_META, "kdf_algo": "argon2id", "kdf_iterations": 1, "kdf_memory_kib": 8, "kdf_parallelism": 1}
    c.post("/api/vault/reset")
    assert c.post("/api/vault/setup", json=tiny).status_code == 422
    monkeypatch.setenv("MASKBOX_ALLOW_TEST_KDF", "1")
    assert c.post("/api/vault/setup", json=tiny).status_code == 201
