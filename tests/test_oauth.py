"""OAuth 2.1 (vault_api as authorization server, mcp_server as resource server) and hosted login."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from mcp_server import server as mcp_srv

REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
RESOURCE = "http://testserver/mcp"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


@pytest.fixture()
def stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from vault_api import db as db_mod
    from vault_api import main as main_mod
    from vault_api import oauth as oauth_mod

    paths = {
        "VAULT_DB_PATH": tmp_path / "vault.db",
        "ALIASES_DB_PATH": tmp_path / "aliases.db",
        "AUDIT_LOG_PATH": tmp_path / "mcp_audit.jsonl",
        "ACCESS_FILE_PATH": tmp_path / "mcp_access.json",
    }
    for name, value in paths.items():
        monkeypatch.setattr(db_mod, name, value)
        monkeypatch.setattr(main_mod, name, value)
    for name in ("ALIASES_DB_PATH", "AUDIT_LOG_PATH", "ACCESS_FILE_PATH"):
        monkeypatch.setattr(mcp_srv, name, paths[name])
    for var in ("MASKBOX_HOSTED", "MASKBOX_PUBLIC_URL", "MASKBOX_OWNER_PASSWORD_HASH", "MASKBOX_MCP_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("MASKBOX_MCP_RESOURCE", RESOURCE)
    monkeypatch.setenv("MASKBOX_AUTH_SERVER_URL", "http://testserver")
    monkeypatch.setenv("MASKBOX_ALLOWED_PACKS", "*")
    monkeypatch.setenv("MASKBOX_ALLOWED_HOSTS", "testserver")
    oauth_mod._CODES.clear()
    oauth_mod._PENDING.clear()
    oauth_mod._LOGIN_FAILS.clear()

    db_mod.init_databases()
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(str(paths["ALIASES_DB_PATH"])) as conn:
        conn.executemany(
            "INSERT INTO aliases (token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, "
            "expires_at, created_at, updated_at) VALUES (?, ?, ?, '', 'neutral', '', '[]', '[]', NULL, ?, ?)",
            [("[[BOSS]]", "work", "Likes bullet points", now, now), ("[[MOM]]", "family", "Warm tone", now, now)],
        )

    mcp_app = mcp_srv.guard_http(
        mcp_srv.build_mcp_server().streamable_http_app(
            json_response=True, stateless_http=True, transport_security=mcp_srv._transport_security()
        )
    )
    with TestClient(main_mod.app) as api, TestClient(mcp_app) as mcp:
        yield SimpleNamespace(api=api, mcp=mcp, oauth=oauth_mod, main=main_mod, paths=paths)


def _register(api) -> str:
    res = api.post("/oauth/register", json={"redirect_uris": [REDIRECT], "client_name": "ChatGPT test"})
    assert res.status_code == 201, res.text
    assert res.json()["token_endpoint_auth_method"] == "none"
    return res.json()["client_id"]


def _authorize(api, client_id: str, challenge: str, packs: list[str], state: str = "st8") -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
        "scope": "aliases:read",
        "resource": RESOURCE,
    }
    page = api.get("/oauth/authorize", params=params)
    assert page.status_code == 200, page.text
    assert "work" in page.text and "family" in page.text
    assert "form-action 'self' https://chatgpt.com" in page.headers["content-security-policy"]
    request_id = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    res = api.post(
        "/oauth/authorize",
        data={"request_id": request_id, "decision": "allow", "pack": packs},
        follow_redirects=False,
    )
    assert res.status_code == 303, res.text
    loc = urlsplit(res.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == REDIRECT
    q = parse_qs(loc.query)
    assert q["state"] == [state] and q["iss"] == ["http://testserver"]
    return q["code"][0]


def _exchange(api, client_id: str, code: str, verifier: str):
    return api.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": RESOURCE,
        },
    )


def _connect(api, packs: list[str]) -> tuple[str, dict]:
    client_id = _register(api)
    verifier, challenge = _pkce()
    code = _authorize(api, client_id, challenge, packs)
    res = _exchange(api, client_id, code, verifier)
    assert res.status_code == 200, res.text
    assert res.headers["cache-control"] == "no-store"
    return client_id, res.json()


def _mcp_call(mcp, token: str | None, tool: str, args: dict | None = None):
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    init = mcp.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
    )
    if init.status_code != 200:
        return init
    return mcp.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}},
    )


def _tool_result(res) -> dict:
    assert res.status_code == 200, res.text
    result = res.json()["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def test_metadata_documents(stack) -> None:
    meta = stack.api.get("/.well-known/oauth-authorization-server")
    assert meta.headers["access-control-allow-origin"] == "*"
    m = meta.json()
    assert m["issuer"] == "http://testserver"
    assert m["code_challenge_methods_supported"] == ["S256"]
    assert m["token_endpoint_auth_methods_supported"] == ["none"]
    assert m["registration_endpoint"].endswith("/oauth/register")
    assert m["client_id_metadata_document_supported"] is True
    assert m["authorization_response_iss_parameter_supported"] is True

    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        prm = stack.mcp.get(path).json()
        assert prm["resource"] == RESOURCE
        assert prm["authorization_servers"] == [m["issuer"]]
        assert prm["scopes_supported"] == ["aliases:read"]


def test_401_with_www_authenticate_once_access_control_is_on(stack, monkeypatch) -> None:
    # Local open mode (no tokens yet) still works without a token.
    assert _mcp_call(stack.mcp, None, "list_packs").status_code == 200
    monkeypatch.setenv("MASKBOX_HOSTED", "1")  # hosted never runs open
    res = _mcp_call(stack.mcp, None, "list_packs")
    assert res.status_code == 401
    header = res.headers["www-authenticate"]
    assert header.startswith("Bearer ")
    assert 'resource_metadata="http://testserver/.well-known/oauth-protected-resource/mcp"' in header
    assert 'scope="aliases:read"' in header
    bad = _mcp_call(stack.mcp, "mbo_nope", "list_packs")
    assert bad.status_code == 401 and 'error="invalid_token"' in bad.headers["www-authenticate"]


def test_full_flow_and_pack_scope_enforced_by_mcp(stack) -> None:
    _, tokens = _connect(stack.api, ["work"])
    assert tokens["token_type"] == "Bearer" and tokens["expires_in"] > 0
    assert tokens["scope"] == "aliases:read packs:work"
    access = json.loads(stack.paths["ACCESS_FILE_PATH"].read_text())
    raw = json.dumps(access)
    assert tokens["access_token"] not in raw and tokens["refresh_token"] not in raw
    assert hashlib.sha256(tokens["access_token"].encode()).hexdigest() in raw

    listed = _tool_result(_mcp_call(stack.mcp, tokens["access_token"], "list_aliases"))
    assert [a["token"] for a in listed["aliases"]] == ["[[BOSS]]"]
    blocked = _tool_result(_mcp_call(stack.mcp, tokens["access_token"], "list_aliases", {"pack": "family"}))
    assert blocked["aliases"] == [] and "outside" in blocked["error"]
    # Without a token the server now refuses (tokens exist).
    assert _mcp_call(stack.mcp, None, "list_aliases").status_code == 401

    # The dashboard lists the connection.
    clients = stack.api.get("/api/oauth/clients", headers={"X-Maskbox": "1"}).json()["clients"]
    assert clients[0]["client_name"] == "ChatGPT test" and clients[0]["allowed_packs"] == "work"


def test_wrong_verifier_and_code_reuse(stack) -> None:
    client_id = _register(stack.api)
    verifier, challenge = _pkce()
    code = _authorize(stack.api, client_id, challenge, ["work"])
    wrong = _exchange(stack.api, client_id, code, _pkce()[0])
    assert wrong.status_code == 400 and wrong.json()["error"] == "invalid_grant"
    # The code is burned after a failed attempt.
    assert _exchange(stack.api, client_id, code, verifier).status_code == 400

    code = _authorize(stack.api, client_id, challenge, ["work"])
    first = _exchange(stack.api, client_id, code, verifier)
    assert first.status_code == 200
    replay = _exchange(stack.api, client_id, code, verifier)
    assert replay.status_code == 400
    # Replaying a code revokes what it produced.
    assert _mcp_call(stack.mcp, first.json()["access_token"], "list_packs").status_code == 401


def test_authorize_rejects_bad_requests(stack) -> None:
    client_id = _register(stack.api)
    _, challenge = _pkce()
    base = {"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}
    # Unregistered redirect: error page, never a redirect.
    page = stack.api.get("/oauth/authorize", params={**base, "redirect_uri": "https://evil.example/cb"},
                         follow_redirects=False)
    assert page.status_code == 400
    # No PKCE / plain PKCE.
    for bad in ({"code_challenge_method": "plain"}, {"code_challenge": ""}):
        res = stack.api.get("/oauth/authorize", params={**base, **bad}, follow_redirects=False)
        assert res.status_code == 303 and "error=invalid_request" in res.headers["location"]
    # Token for another server.
    res = stack.api.get("/oauth/authorize", params={**base, "resource": "https://other.example/mcp"},
                        follow_redirects=False)
    assert "error=invalid_target" in res.headers["location"]
    # Registration refuses non-loopback http redirect URIs.
    assert stack.api.post("/oauth/register", json={"redirect_uris": ["http://evil.example/cb"]}).status_code == 400


def test_consent_post_needs_its_cookie_and_deny_works(stack) -> None:
    client_id = _register(stack.api)
    _, challenge = _pkce()
    page = stack.api.get("/oauth/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
    request_id = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    # A cross-site form post would arrive without the SameSite=Strict consent cookie.
    with TestClient(stack.main.app) as other:
        res = other.post("/oauth/authorize", data={"request_id": request_id, "decision": "allow", "pack": "work"},
                         follow_redirects=False)
        assert res.status_code == 403
    res = stack.api.post("/oauth/authorize", data={"request_id": request_id, "decision": "allow", "pack": "work"},
                         headers={"Origin": "https://evil.example"}, follow_redirects=False)
    assert res.status_code == 403

    page = stack.api.get("/oauth/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
    request_id = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    res = stack.api.post("/oauth/authorize", data={"request_id": request_id, "decision": "deny"},
                         follow_redirects=False)
    assert "error=access_denied" in res.headers["location"] and "iss=" in res.headers["location"]


def test_expired_access_token_rejected(stack, monkeypatch) -> None:
    monkeypatch.setattr(stack.oauth, "ACCESS_TTL", -5)
    _, tokens = _connect(stack.api, ["work"])
    assert _mcp_call(stack.mcp, tokens["access_token"], "list_packs").status_code == 401

    # And the MCP server checks expires_at itself, even if a stale entry is still listed.
    token = "mbo_stale"
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    stack.paths["ACCESS_FILE_PATH"].write_text(json.dumps({"locked": False, "tokens": [{
        "token_hash": hashlib.sha256(token.encode()).hexdigest(), "allowed_packs": "*", "revoked": False,
        "kind": "oauth", "scope": "aliases:read", "expires_at": past, "resource": RESOURCE}]}))
    res = _mcp_call(stack.mcp, token, "list_packs")
    assert res.status_code == 401 and "expired" in res.json()["error_description"]


def test_token_for_another_audience_rejected_by_mcp(stack) -> None:
    token = "mbo_other"
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    stack.paths["ACCESS_FILE_PATH"].write_text(json.dumps({"locked": False, "tokens": [{
        "token_hash": hashlib.sha256(token.encode()).hexdigest(), "allowed_packs": "*", "revoked": False,
        "kind": "oauth", "scope": "aliases:read", "expires_at": future, "resource": "https://other.example/mcp"}]}))
    assert _mcp_call(stack.mcp, token, "list_packs").status_code == 401


def test_refresh_rotation_and_reuse_detection(stack) -> None:
    client_id, first = _connect(stack.api, ["work", "family"])

    def refresh(token: str):
        return stack.api.post("/oauth/token", data={
            "grant_type": "refresh_token", "refresh_token": token, "client_id": client_id})

    second = refresh(first["refresh_token"])
    assert second.status_code == 200
    second = second.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert second["scope"] == "aliases:read packs:family packs:work"
    assert _mcp_call(stack.mcp, second["access_token"], "list_packs").status_code == 200

    # Wrong client cannot use it.
    assert stack.api.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": second["refresh_token"], "client_id": "mbc_x"}
    ).status_code == 400

    # Reusing the rotated-out refresh token revokes the whole grant.
    reuse = refresh(first["refresh_token"])
    assert reuse.status_code == 400 and "reuse" in reuse.json()["error_description"]
    assert refresh(second["refresh_token"]).status_code == 400
    assert _mcp_call(stack.mcp, second["access_token"], "list_packs").status_code == 401
    clients = stack.api.get("/api/oauth/clients").json()["clients"]
    assert clients[0]["revoked"] is True


def test_revoke_endpoint_dashboard_revoke_and_panic(stack) -> None:
    _, a = _connect(stack.api, ["work"])
    assert stack.api.post("/oauth/revoke", data={"token": a["refresh_token"]}).status_code == 200
    assert _mcp_call(stack.mcp, a["access_token"], "list_packs").status_code == 401
    assert stack.api.post("/oauth/revoke", data={"token": "never-issued"}).status_code == 200

    _, b = _connect(stack.api, ["work"])
    grant = stack.api.get("/api/oauth/clients").json()["clients"][0]
    assert stack.api.post(f"/api/oauth/clients/{grant['id']}/revoke").status_code == 403  # CSRF header missing
    assert stack.api.post(f"/api/oauth/clients/{grant['id']}/revoke", headers={"X-Maskbox": "1"}).status_code == 200
    assert _mcp_call(stack.mcp, b["access_token"], "list_packs").status_code == 401

    # Panic lock revokes OAuth connections and manual tokens alike.
    manual = stack.api.post("/api/tokens", json={"label": "Claude", "allowed_packs": "work"},
                            headers={"X-Maskbox": "1"}).json()["token"]
    client_id, c = _connect(stack.api, ["family"])
    assert _mcp_call(stack.mcp, c["access_token"], "list_packs").status_code == 200
    assert _mcp_call(stack.mcp, manual, "list_packs").status_code == 200
    panic = stack.api.post("/api/tokens/panic-revoke", headers={"X-Maskbox": "1"}).json()
    assert panic["revoked_count"] == 2
    assert _mcp_call(stack.mcp, c["access_token"], "list_packs").status_code == 401
    assert _mcp_call(stack.mcp, manual, "list_packs").status_code == 401
    assert stack.api.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": c["refresh_token"], "client_id": client_id}
    ).status_code == 400


def test_manual_tokens_still_work_alongside_oauth(stack) -> None:
    manual = stack.api.post("/api/tokens", json={"label": "Cursor", "allowed_packs": "family"},
                            headers={"X-Maskbox": "1"}).json()["token"]
    _connect(stack.api, ["work"])
    listed = _tool_result(_mcp_call(stack.mcp, manual, "list_aliases"))
    assert [a["token"] for a in listed["aliases"]] == ["[[MOM]]"]


def test_oauth_endpoints_cross_origin_but_dashboard_api_still_guarded(stack) -> None:
    evil = {"Origin": "https://evil.example"}
    pre = stack.api.options("/oauth/token", headers={**evil, "Access-Control-Request-Method": "POST"})
    assert pre.status_code == 204 and pre.headers["access-control-allow-origin"] == "*"
    reg = stack.api.post("/oauth/register", json={"redirect_uris": [REDIRECT]}, headers=evil)
    assert reg.status_code == 201 and reg.headers["access-control-allow-origin"] == "*"
    tok = stack.api.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"}, headers=evil)
    assert tok.status_code == 400 and tok.json()["error"] == "invalid_grant"
    # Dashboard writes from another origin are still blocked, with or without the header.
    assert stack.api.post("/api/tokens/panic-revoke", headers={**evil, "X-Maskbox": "1"}).status_code == 403
    assert stack.api.post("/api/tokens/panic-revoke").status_code == 403


def test_client_id_metadata_document(stack, monkeypatch) -> None:
    cimd = "https://chatgpt.com/oauth/client.json"
    monkeypatch.setattr(stack.oauth, "_fetch_json", lambda url: {
        "client_id": url, "client_name": "ChatGPT", "redirect_uris": [REDIRECT]})
    stack.oauth._CIMD_CACHE.clear()
    verifier, challenge = _pkce()
    code = _authorize(stack.api, cimd, challenge, ["work"])
    assert _exchange(stack.api, cimd, code, verifier).status_code == 200
    # Hosts outside the allowlist are never fetched.
    called = []
    monkeypatch.setattr(stack.oauth, "_fetch_json", lambda url: called.append(url))
    page = stack.api.get("/oauth/authorize", params={"client_id": "https://evil.example/client.json",
                                                    "redirect_uri": REDIRECT})
    assert page.status_code == 400 and called == []


# ---------------------------------------------------------------------------
# Hosted mode owner login
# ---------------------------------------------------------------------------


@pytest.fixture()
def hosted(stack, monkeypatch):
    monkeypatch.setenv("MASKBOX_HOSTED", "1")
    monkeypatch.setenv("MASKBOX_PUBLIC_URL", "https://testserver")
    monkeypatch.setenv("MASKBOX_OWNER_PASSWORD_HASH", stack.oauth.hash_password("correct horse battery", n=2**12))
    with TestClient(stack.main.app, base_url="https://testserver") as c:
        yield c


def _login(c, password: str, next_path: str = "/"):
    return c.post("/owner/login", data={"password": password, "next": next_path}, follow_redirects=False)


def test_hosted_api_requires_owner_login(stack, hosted) -> None:
    h = {"X-Maskbox": "1"}
    res = hosted.get("/api/aliases", headers=h)
    assert res.status_code == 401 and res.json()["login_required"] is True
    assert hosted.get("/api/vault/meta").status_code == 401
    assert hosted.post("/api/vault/reset", headers=h).status_code == 401
    assert hosted.get("/", follow_redirects=False).headers["location"] == "/owner/login"
    assert hosted.get("/owner/login").status_code == 200

    assert _login(hosted, "wrong password!").status_code == 401
    assert _login(hosted, "correct horse battery", "//evil.example").headers["location"] == "/"
    cookie = hosted.cookies.get("__Host-maskbox_owner")
    assert cookie
    raw = hosted.cookies.jar
    flags = next(c for c in raw if c.name == "__Host-maskbox_owner")
    assert flags.secure and flags.has_nonstandard_attr("HttpOnly")
    assert hosted.get("/api/aliases", headers=h).status_code == 200
    assert hosted.get("/", follow_redirects=False).status_code == 200

    # Changing the owner credential ends existing sessions.
    import os
    os.environ["MASKBOX_OWNER_PASSWORD_HASH"] = stack.oauth.hash_password("another long password", n=2**12)
    assert hosted.get("/api/aliases", headers=h).status_code == 401

    # Logout clears the session.
    assert _login(hosted, "another long password").status_code == 303
    assert hosted.post("/owner/logout", follow_redirects=False).status_code == 303
    assert hosted.get("/api/aliases", headers=h).status_code == 401


def test_hosted_login_rate_limited(stack, hosted) -> None:
    for _ in range(10):
        assert _login(hosted, "nope nope nope").status_code == 401
    assert _login(hosted, "correct horse battery").status_code == 429


def test_hosted_consent_requires_login(stack, hosted, monkeypatch) -> None:
    monkeypatch.setenv("MASKBOX_MCP_RESOURCE", "https://testserver/mcp")
    client_id = hosted.post("/oauth/register", json={"redirect_uris": [REDIRECT]}).json()["client_id"]
    _, challenge = _pkce()
    params = {"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
              "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}
    res = hosted.get("/oauth/authorize", params=params, follow_redirects=False)
    assert res.status_code == 303 and res.headers["location"].startswith("/owner/login?next=%2Foauth%2Fauthorize")
    nxt = parse_qs(urlsplit(res.headers["location"]).query)["next"][0]
    back = _login(hosted, "correct horse battery", nxt)
    assert back.headers["location"] == nxt
    page = hosted.get(nxt)
    assert page.status_code == 200 and "Connect" in page.text
    assert hosted.get("/.well-known/oauth-authorization-server").json()["issuer"] == "https://testserver"


def test_hosted_mode_refuses_to_start_without_owner_credential(stack, monkeypatch) -> None:
    monkeypatch.setenv("MASKBOX_HOSTED", "1")
    monkeypatch.setenv("MASKBOX_PUBLIC_URL", "https://testserver")
    with pytest.raises(RuntimeError, match="OWNER_PASSWORD_HASH"):
        with TestClient(stack.main.app):
            pass
    monkeypatch.setenv("MASKBOX_OWNER_PASSWORD_HASH", "scrypt:16:1:1:00:00")
    monkeypatch.setenv("MASKBOX_PUBLIC_URL", "http://plain.example")
    with pytest.raises(RuntimeError, match="https"):
        with TestClient(stack.main.app):
            pass


def test_password_hash_roundtrip(stack) -> None:
    encoded = stack.oauth.hash_password("a long owner password", n=2**12)
    assert encoded.startswith("scrypt:") and "$" not in encoded
    assert stack.oauth.verify_password("a long owner password", encoded)
    assert not stack.oauth.verify_password("A long owner password", encoded)
    assert not stack.oauth.verify_password("x", "garbage")


# ---------------------------------------------------------------------------
# Fail closed on a missing or unreadable access manifest
# ---------------------------------------------------------------------------


def _unauth_list(stack) -> dict:
    mcp_srv._REQUEST_TOKEN.set(None)
    return mcp_srv.query_list_aliases(db_path=stack.paths["ALIASES_DB_PATH"])


def test_missing_manifest_open_only_in_explicit_local_mode(stack, monkeypatch) -> None:
    stack.paths["ACCESS_FILE_PATH"].unlink()
    mcp_srv._LAST_GOOD.update(path=None, data=None)
    # Explicit local open mode: no file, not hosted, nothing configured.
    assert sorted(a["token"] for a in _unauth_list(stack)["aliases"]) == ["[[BOSS]]", "[[MOM]]"]
    # Any configured auth turns a missing file into a denial.
    monkeypatch.setenv("MASKBOX_MCP_TOKEN", "mbx_whatever")
    assert "not found" in _unauth_list(stack)["error"]
    monkeypatch.delenv("MASKBOX_MCP_TOKEN")
    monkeypatch.setenv("MASKBOX_PUBLIC_URL", "https://maskbox.example")
    assert "error" in _unauth_list(stack)
    monkeypatch.delenv("MASKBOX_PUBLIC_URL")
    monkeypatch.setenv("MASKBOX_HOSTED", "1")
    assert "error" in _unauth_list(stack)
    res = _mcp_call(stack.mcp, None, "list_aliases")
    assert res.status_code == 401 and "resource_metadata=" in res.headers["www-authenticate"]
    # A presented bearer cannot be checked without the file: denied too.
    monkeypatch.delenv("MASKBOX_HOSTED")
    assert _mcp_call(stack.mcp, "mbx_anything", "list_aliases").status_code == 401


def test_truncated_manifest_denies(stack, monkeypatch) -> None:
    monkeypatch.setenv("MASKBOX_HOSTED", "1")
    access = stack.paths["ACCESS_FILE_PATH"]
    full = access.read_text()
    mcp_srv._LAST_GOOD.update(path=None, data=None)
    for broken in (full[: len(full) // 2], "", "[]"):
        access.write_text(broken)
        assert _mcp_call(stack.mcp, None, "list_aliases").status_code == 401
        assert "unreadable" in _unauth_list(stack)["error"]
    # Not hosted either: a broken file never means open.
    monkeypatch.delenv("MASKBOX_HOSTED")
    access.write_text(full[:10])
    assert "error" in _unauth_list(stack)


def test_unreadable_manifest_uses_last_good_briefly_then_denies(stack, monkeypatch) -> None:
    _, tokens = _connect(stack.api, ["work"])
    good = _tool_result(_mcp_call(stack.mcp, tokens["access_token"], "list_aliases"))
    assert [a["token"] for a in good["aliases"]] == ["[[BOSS]]"]
    stack.paths["ACCESS_FILE_PATH"].write_text('{"locked": fal')
    # Within the grace window the last good list is used (token still checked).
    assert _mcp_call(stack.mcp, tokens["access_token"], "list_aliases").status_code == 200
    assert _mcp_call(stack.mcp, None, "list_aliases").status_code == 401
    monkeypatch.setattr(mcp_srv, "MANIFEST_GRACE_SECONDS", 0.0)
    assert _mcp_call(stack.mcp, tokens["access_token"], "list_aliases").status_code == 401


def test_publish_read_race_never_opens(stack, monkeypatch) -> None:
    import threading

    _connect(stack.api, ["work"])  # an active token exists, so unauthenticated calls must fail
    monkeypatch.setenv("MASKBOX_HOSTED", "1")
    stop = threading.Event()
    errors: list[BaseException] = []

    def publisher() -> None:
        try:
            while not stop.is_set():
                stack.main.publish_mcp_access()
        except BaseException as exc:  # surface failures in the main thread
            errors.append(exc)

    threads = [threading.Thread(target=publisher) for _ in range(2)]
    for t in threads:
        t.start()
    try:
        results = [mcp_srv._authorize() for _ in range(1500)]
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert not errors
    assert all(results), "an unauthenticated call was allowed during a publish"
    # Atomic publish: readers always see a whole file.
    states = {mcp_srv._load_access_manifest()[0] for _ in range(50)}
    assert states == {"ok"}


def test_publish_is_atomic(stack) -> None:
    folder = stack.paths["ACCESS_FILE_PATH"].parent
    stack.main.publish_mcp_access()
    assert not [p for p in folder.iterdir() if p.name.endswith(".tmp")]
    json.loads(stack.paths["ACCESS_FILE_PATH"].read_text())


def test_mcp_resource_falls_back_to_mcp_public_url(monkeypatch) -> None:
    for var in ("MASKBOX_MCP_RESOURCE", "MASKBOX_PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("MASKBOX_MCP_PUBLIC_URL", "https://mcp.example/mcp/")
    from vault_api import oauth as oauth_mod

    assert mcp_srv._resource_url() == oauth_mod.expected_resource() == "https://mcp.example/mcp"


# ---------------------------------------------------------------------------
# Consent never pre-ticks, login lockout keys, health and docs in hosted mode
# ---------------------------------------------------------------------------


def test_consent_starts_unticked_and_warns_on_all_packs(stack) -> None:
    client_id = _register(stack.api)
    _, challenge = _pkce()
    page = stack.api.get("/oauth/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge,
        "code_challenge_method": "S256", "state": "s", "scope": "aliases:read packs:*"})
    assert page.status_code == 200
    assert "checked" not in page.text
    assert "asks for every pack" in page.text
    request_id = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    # Allow with nothing ticked re-asks instead of granting or redirecting.
    again = stack.api.post("/oauth/authorize", data={"request_id": request_id, "decision": "allow"},
                           follow_redirects=False)
    assert again.status_code == 200 and "Tick at least one pack" in again.text
    assert "asks for every pack" in again.text
    rid2 = re.search(r"name='request_id' value='([^']+)'", again.text).group(1)
    assert rid2 != request_id
    done = stack.api.post("/oauth/authorize", data={"request_id": rid2, "decision": "allow", "pack": "work"},
                          follow_redirects=False)
    assert done.status_code == 303 and "code=" in done.headers["location"]


def test_lockout_ignores_untrusted_ip_headers(stack, hosted, monkeypatch) -> None:
    monkeypatch.delenv("MASKBOX_TRUSTED_IP_HEADER", raising=False)
    for i in range(10):
        r = hosted.post("/owner/login", data={"password": "nope nope nope"}, follow_redirects=False,
                        headers={"Fly-Client-IP": f"10.0.0.{i}", "X-Forwarded-For": f"10.1.0.{i}"})
        assert r.status_code == 401
    r = hosted.post("/owner/login", data={"password": "correct horse battery"}, follow_redirects=False,
                    headers={"Fly-Client-IP": "10.9.9.9", "X-Forwarded-For": "10.9.9.9"})
    assert r.status_code == 429


def test_lockout_uses_only_the_configured_header(stack, hosted, monkeypatch) -> None:
    monkeypatch.setenv("MASKBOX_TRUSTED_IP_HEADER", "X-Forwarded-For")
    for _ in range(10):
        hosted.post("/owner/login", data={"password": "nope nope nope"}, headers={"X-Forwarded-For": "1.1.1.1"})
    blocked = hosted.post("/owner/login", data={"password": "correct horse battery"},
                          headers={"X-Forwarded-For": "1.1.1.1", "Fly-Client-IP": "2.2.2.2"}, follow_redirects=False)
    assert blocked.status_code == 429
    other = hosted.post("/owner/login", data={"password": "correct horse battery"},
                        headers={"X-Forwarded-For": "3.3.3.3"}, follow_redirects=False)
    assert other.status_code == 303
    # Forged leading entries do not change the key: the proxy's (last) entry counts.
    forged = hosted.post("/owner/login", data={"password": "correct horse battery"},
                         headers={"X-Forwarded-For": "9.9.9.9, 1.1.1.1"}, follow_redirects=False)
    assert forged.status_code == 429


def test_global_login_limit_and_bounded_store(stack, hosted, monkeypatch) -> None:
    monkeypatch.setenv("MASKBOX_TRUSTED_IP_HEADER", "X-Forwarded-For")
    monkeypatch.setattr(stack.oauth, "LOGIN_FAILS_GLOBAL", 12)
    monkeypatch.setattr(stack.oauth, "LOGIN_FAILS_MAX_KEYS", 5)
    for i in range(12):
        r = hosted.post("/owner/login", data={"password": "nope nope nope"}, headers={"X-Forwarded-For": f"5.5.5.{i}"})
        assert r.status_code == 401
    assert len(stack.oauth._LOGIN_FAILS) <= 6  # 5 clients + the global counter
    fresh = hosted.post("/owner/login", data={"password": "correct horse battery"},
                        headers={"X-Forwarded-For": "6.6.6.6"}, follow_redirects=False)
    assert fresh.status_code == 429
    # The cap throttles rather than locks: once the last failure is GLOBAL_THROTTLE old, the owner gets in.
    g = stack.oauth._GLOBAL_KEY
    stack.oauth._LOGIN_FAILS[g] = [t - stack.oauth.GLOBAL_THROTTLE - 1 for t in stack.oauth._LOGIN_FAILS[g]]
    owner = hosted.post("/owner/login", data={"password": "correct horse battery"},
                        headers={"X-Forwarded-For": "6.6.6.6"}, follow_redirects=False)
    assert owner.status_code == 303


def test_hosted_healthz_open_but_api_health_and_docs_closed(stack, hosted) -> None:
    hz = hosted.get("/healthz")
    assert hz.status_code == 200 and hz.json() == {"status": "ok"}
    assert hosted.get("/api/health").status_code == 401
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert hosted.get(path).status_code == 401, path
