"""OAuth 2.1 authorization server for MCP clients, plus the hosted-mode owner login.

vault_api is the authorization server; mcp_server is the resource server.
Access and refresh tokens are opaque random strings. Only their SHA-256 hashes are
stored (vault.db) and published, with pack scopes and expiry, to the MCP access file.
mcp_server keeps doing a plain hash lookup: no JWTs, no keys, no crypto there.

Endpoints:
  GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
  POST /oauth/register                           RFC 7591 dynamic client registration
  GET  /oauth/authorize                          consent screen (PKCE S256 required)
  POST /oauth/authorize                          owner's decision
  POST /oauth/token                              authorization_code / refresh_token (rotation)
  POST /oauth/revoke                             RFC 7009
  GET  /api/oauth/clients, POST /api/oauth/clients/{id}/revoke   dashboard
  GET/POST /owner/login, POST /owner/logout      hosted-mode owner session
Client ID Metadata Documents (an https client_id, what ChatGPT uses) are fetched
only from hosts in MASKBOX_OAUTH_CIMD_HOSTS (default chatgpt.com).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .db import connect_aliases_db, connect_vault_db

router = APIRouter()

SCOPE = "aliases:read"
ACCESS_TTL = int(os.getenv("MASKBOX_OAUTH_ACCESS_TTL", "3600"))
REFRESH_TTL = int(os.getenv("MASKBOX_OAUTH_REFRESH_TTL", str(30 * 24 * 3600)))
CODE_TTL = 300
CONSENT_TTL = 600
SESSION_TTL = 12 * 3600
MAX_CLIENTS = 500
PACK_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
LOOPBACK = {"localhost", "127.0.0.1", "::1"}

# Short-lived, single-process state. shortcut: lost on restart and not shared across
# workers; fine for one uvicorn process, move to vault.db if you ever run several.
_PENDING: dict[str, dict[str, Any]] = {}
_CODES: dict[str, dict[str, Any]] = {}
_CIMD_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_LOGIN_FAILS: dict[str, list[float]] = {}


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def hosted() -> bool:
    return os.getenv("MASKBOX_HOSTED", "").strip().lower() in {"1", "true", "yes"}


def public_url() -> str:
    return os.getenv("MASKBOX_PUBLIC_URL", "").strip().rstrip("/")


def issuer(request: Request) -> str:
    return public_url() or f"{request.url.scheme}://{request.headers.get('host') or request.url.netloc}"


def expected_resource() -> str:
    explicit = os.getenv("MASKBOX_MCP_RESOURCE", "").strip().rstrip("/")
    if explicit:
        return explicit
    if public_url():
        return public_url() + "/mcp"
    return os.getenv("MASKBOX_MCP_PUBLIC_URL", "http://localhost:8001/mcp").strip().rstrip("/")


def _norm_url(url: str) -> str:
    parts = urlsplit(url.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def _secure(request: Request) -> bool:
    return request.url.scheme == "https" or issuer(request).startswith("https://")


def _cookie_name(base: str, request: Request) -> str:
    # __Host- pins the cookie to this exact origin; it needs Secure, so only over HTTPS.
    return f"__Host-{base}" if _secure(request) else base


def check_startup() -> None:
    """Hosted mode fails closed: no owner credential or no HTTPS URL means no start."""
    if not hosted():
        return
    if not os.getenv("MASKBOX_OWNER_PASSWORD_HASH", "").strip():
        raise RuntimeError(
            "MASKBOX_HOSTED=1 needs MASKBOX_OWNER_PASSWORD_HASH. "
            "Make one with: python -m vault_api.oauth hash-password"
        )
    if not public_url().startswith("https://"):
        raise RuntimeError("MASKBOX_HOSTED=1 needs MASKBOX_PUBLIC_URL=https://your.domain")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _expired(value: str | None) -> bool:
    if not value:
        return True
    return datetime.fromisoformat(value.replace("Z", "+00:00")) <= _now()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _form(body: bytes) -> dict[str, list[str]]:
    return parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)


def _first(form: dict[str, list[str]], key: str) -> str:
    vals = form.get(key) or [""]
    return vals[0]


def _no_store(resp: Response) -> Response:
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


def _oauth_error(error: str, description: str, status: int = 400) -> Response:
    return _no_store(JSONResponse(status_code=status, content={"error": error, "error_description": description}))


def _same_origin(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        # Browsers send Origin on form POSTs; a missing one is a non-browser client.
        return True
    own = f"{request.url.scheme}://{request.headers.get('host', '')}"
    return origin in {own, issuer(request)}


def _safe_next(value: str) -> str:
    if value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/"


def _valid_redirect_uri(uri: str) -> bool:
    parts = urlsplit(uri)
    if parts.fragment or not parts.netloc or parts.username or parts.password:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and (parts.hostname or "") in LOOPBACK


def _packs_available() -> list[str]:
    with connect_aliases_db() as aconn:
        rows = aconn.execute("SELECT DISTINCT pack FROM aliases ORDER BY pack").fetchall()
    return [r["pack"] for r in rows]


def _scope_string(packs: str) -> str:
    if packs == "*":
        return f"{SCOPE} packs:*"
    return " ".join([SCOPE, *[f"packs:{p}" for p in packs.split(",") if p]])


def _publish(locked: bool | None = None) -> None:
    from .main import publish_mcp_access  # main imports this module

    publish_mcp_access(locked=locked)


# ---------------------------------------------------------------------------
# Clients: dynamic registration and Client ID Metadata Documents
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


def _fetch_json(url: str) -> Any:
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "maskbox-oauth"})
    with opener.open(req, timeout=5) as resp:
        body = resp.read(64 * 1024 + 1)
    if len(body) > 64 * 1024:
        raise ValueError("client metadata too large")
    return json.loads(body)


def _cimd_hosts() -> set[str]:
    raw = os.getenv("MASKBOX_OAUTH_CIMD_HOSTS", "chatgpt.com")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _cimd_client(client_id: str) -> dict[str, Any] | None:
    parts = urlsplit(client_id)
    if parts.scheme != "https" or (parts.hostname or "").lower() not in _cimd_hosts():
        return None
    if parts.fragment or parts.username or parts.password or not parts.path.strip("/"):
        return None
    cached = _CIMD_CACHE.get(client_id)
    if cached and cached[0] > time.time():
        return cached[1]
    try:
        doc = _fetch_json(client_id)
    except Exception:
        return None
    if not isinstance(doc, dict) or doc.get("client_id") != client_id:
        return None
    uris = doc.get("redirect_uris")
    if not isinstance(uris, list) or not all(isinstance(u, str) and _valid_redirect_uri(u) for u in uris):
        return None
    client = {
        "client_id": client_id,
        "client_name": str(doc.get("client_name") or parts.hostname)[:100],
        "redirect_uris": uris,
    }
    _CIMD_CACHE[client_id] = (time.time() + 3600, client)
    return client


def get_client(client_id: str) -> dict[str, Any] | None:
    if not client_id:
        return None
    if client_id.startswith("https://"):
        return _cimd_client(client_id)
    with connect_vault_db() as vconn:
        row = vconn.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
    if not row:
        return None
    return {
        "client_id": row["client_id"],
        "client_name": row["client_name"],
        "redirect_uris": json.loads(row["redirect_uris_json"]),
    }


@router.get("/.well-known/oauth-authorization-server")
def authorization_server_metadata(request: Request) -> JSONResponse:
    base = issuer(request)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [SCOPE],
            "client_id_metadata_document_supported": True,
            "authorization_response_iss_parameter_supported": True,
            "service_documentation": f"{base}/project-docs/CHATGPT-APP.md",
        }
    )


@router.post("/oauth/register", status_code=201)
async def register_client(request: Request) -> Response:
    try:
        meta = json.loads(await request.body() or b"{}")
    except ValueError:
        return _oauth_error("invalid_client_metadata", "Body must be JSON.")
    if not isinstance(meta, dict):
        return _oauth_error("invalid_client_metadata", "Body must be a JSON object.")
    uris = meta.get("redirect_uris")
    if (
        not isinstance(uris, list)
        or not 1 <= len(uris) <= 10
        or not all(isinstance(u, str) and len(u) <= 500 and _valid_redirect_uri(u) for u in uris)
    ):
        return _oauth_error(
            "invalid_redirect_uri", "redirect_uris must be 1-10 https (or http loopback) URLs without fragments."
        )
    name = str(meta.get("client_name") or "MCP client").strip()[:100] or "MCP client"
    with connect_vault_db() as vconn:
        if vconn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] >= MAX_CLIENTS:
            return _oauth_error("invalid_client_metadata", "Too many registered clients.", 429)
        client_id = f"mbc_{secrets.token_urlsafe(16)}"
        issued = int(time.time())
        vconn.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)",
            (client_id, name, json.dumps(uris), _iso(_now())),
        )
    # Public clients only: PKCE protects the code, so no client secret is issued.
    return _no_store(
        JSONResponse(
            status_code=201,
            content={
                "client_id": client_id,
                "client_id_issued_at": issued,
                "client_name": name,
                "redirect_uris": uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": SCOPE,
            },
        )
    )


# ---------------------------------------------------------------------------
# Authorize + consent
# ---------------------------------------------------------------------------


PAGE_STYLE = """
body{display:grid;place-items:center;min-height:100vh;padding:16px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);padding:24px;max-width:460px;width:100%}
.card h1{font-size:20px;margin-bottom:6px}.card p{color:var(--muted);margin:8px 0}
.packs{display:grid;gap:6px;margin:14px 0}.packs label{display:flex;gap:8px;align-items:center;padding:8px 10px;border:1px solid var(--border);border-radius:var(--radius-sm)}
.row{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}.fine{font-size:13px}
input[type=password]{width:100%;padding:10px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--surface);color:var(--text);font:inherit}
code{font-family:var(--mono);font-size:13px}.err{color:var(--danger)}
"""


def _page(title: str, body: str, form_targets: str = "'self'", status: int = 200) -> HTMLResponse:
    doc = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{html.escape(title)} · maskbox</title>"
        "<link rel='stylesheet' href='/static/styles.css'>"
        f"<style>{PAGE_STYLE}</style></head><body><main class='card'>{body}</main></body></html>"
    )
    resp = HTMLResponse(doc, status_code=status)
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        f"form-action {form_targets}; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    )
    return _no_store(resp)


def _error_page(message: str, status: int = 400) -> HTMLResponse:
    return _page("Can't connect", f"<h1>Can't connect this app</h1><p class='err'>{html.escape(message)}</p>", status=status)


def _redirect_with(redirect_uri: str, params: dict[str, str]) -> RedirectResponse:
    sep = "&" if urlsplit(redirect_uri).query else "?"
    return RedirectResponse(redirect_uri + sep + urlencode({k: v for k, v in params.items() if v}), status_code=303)


def _purge(store: dict[str, dict[str, Any]]) -> None:
    now = time.time()
    for key in [k for k, v in store.items() if v["expires"] < now]:
        store.pop(key, None)


@router.get("/oauth/authorize")
def authorize(request: Request) -> Response:
    q = request.query_params
    client = get_client(q.get("client_id", ""))
    redirect_uri = q.get("redirect_uri", "")
    # Without a known client and an exact redirect match we must not redirect anywhere.
    if not client:
        return _error_page("Unknown app (client_id). Remove and re-add the connection in your AI app.")
    if redirect_uri not in client["redirect_uris"]:
        return _error_page("This redirect address is not registered for the app.")

    iss = issuer(request)
    state = q.get("state", "")

    def fail(error: str, description: str) -> RedirectResponse:
        return _redirect_with(redirect_uri, {"error": error, "error_description": description, "state": state, "iss": iss})

    if q.get("response_type") != "code":
        return fail("unsupported_response_type", "Only response_type=code is supported.")
    challenge = q.get("code_challenge", "")
    if q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", challenge):
        return fail("invalid_request", "PKCE with code_challenge_method=S256 is required.")
    resource = (q.get("resource") or expected_resource()).strip()
    if _norm_url(resource) != _norm_url(expected_resource()):
        return fail("invalid_target", "Unknown resource. This server only issues tokens for its own MCP endpoint.")

    if hosted() and not owner_logged_in(request):
        nxt = request.url.path + "?" + request.url.query
        return RedirectResponse("/owner/login?next=" + quote(nxt, safe=""), status_code=303)

    requested = sorted({s[6:] for s in q.get("scope", "").split() if s.startswith("packs:")})
    return _consent_page(request, {
        "client_id": client["client_id"],
        "client_name": client["client_name"],
        "redirect_uri": redirect_uri,
        "challenge": challenge,
        "resource": resource,
        "state": state,
        "requested": requested,
    })


def _consent_page(request: Request, pending: dict[str, Any], error: str = "") -> HTMLResponse:
    """Nothing is pre-ticked: the owner picks packs explicitly every time."""
    _purge(_PENDING)
    request_id = secrets.token_urlsafe(24)
    _PENDING[request_id] = {**pending, "expires": time.time() + CONSENT_TTL}
    requested = pending.get("requested") or []
    packs = _packs_available()

    def box(value: str, label: str) -> str:
        return (
            f"<label><input type='checkbox' name='pack' value='{html.escape(value)}'>"
            f"<span>{label}</span></label>"
        )

    boxes = "".join(box(p, html.escape(p)) for p in packs)
    boxes += box("*", "All packs, including ones you add later")
    notes = ""
    if "*" in requested:
        notes += (
            "<p class='err' role='alert'><strong>This app asks for every pack.</strong> "
            "Tick only the packs it really needs.</p>"
        )
    elif requested:
        notes += f"<p class='fine'>The app asked for: <code>{html.escape(', '.join(requested))}</code></p>"
    if error:
        notes += f"<p class='err' role='alert'>{html.escape(error)}</p>"
    target = urlsplit(pending["redirect_uri"])
    body = (
        f"<h1>Connect {html.escape(pending['client_name'])} to maskbox?</h1>"
        "<p>It will read alias tokens and safe notes from the packs you tick. Real values never leave your vault.</p>"
        f"{notes}<p class='fine'>Sends you back to <code>{html.escape(target.netloc)}</code>. "
        f"App ID <code>{html.escape(pending['client_id'][:80])}</code></p>"
        "<form method='post' action='/oauth/authorize'>"
        f"<input type='hidden' name='request_id' value='{request_id}'>"
        f"<fieldset class='packs' style='border:0;padding:0'><legend class='fine'>Packs this app may read</legend>{boxes}</fieldset>"
        "<div class='row'><button class='btn' name='decision' value='deny'>Cancel</button>"
        "<button class='btn primary' name='decision' value='allow'>Allow</button></div></form>"
    )
    resp = _page("Connect app", body, form_targets=f"'self' {target.scheme}://{target.netloc}")
    resp.set_cookie(
        _cookie_name("maskbox_consent", request), request_id, max_age=CONSENT_TTL,
        httponly=True, secure=_secure(request), samesite="strict", path="/",
    )
    return resp


@router.post("/oauth/authorize")
async def authorize_decision(request: Request) -> Response:
    form = _form(await request.body())
    request_id = _first(form, "request_id")
    # The consent cookie is SameSite=Strict, so another site cannot submit this form for you.
    if not request_id or request.cookies.get(_cookie_name("maskbox_consent", request)) != request_id:
        return _error_page("This consent screen expired or was opened elsewhere. Start the connection again.", 403)
    if not _same_origin(request):
        return _error_page("Cross-site request blocked.", 403)
    pending = _PENDING.pop(request_id, None)
    if not pending or pending["expires"] < time.time():
        return _error_page("This consent screen expired. Start the connection again.", 400)
    if hosted() and not owner_logged_in(request):
        return _error_page("Sign in to maskbox first.", 401)

    iss = issuer(request)
    if _first(form, "decision") != "allow":
        return _redirect_with(
            pending["redirect_uri"],
            {"error": "access_denied", "error_description": "The owner declined.", "state": pending["state"], "iss": iss},
        )
    chosen = [p for p in form.get("pack", []) if p == "*" or PACK_RE.match(p)]
    if not chosen:
        pending.pop("expires", None)
        return _consent_page(request, pending, "Tick at least one pack, or press Cancel.")
    packs = "*" if "*" in chosen else ",".join(sorted(set(chosen)))

    _purge(_CODES)
    code = secrets.token_urlsafe(32)
    _CODES[_sha(code)] = {**pending, "packs": packs, "expires": time.time() + CODE_TTL, "used": False, "grant_id": None}
    resp = _redirect_with(pending["redirect_uri"], {"code": code, "state": pending["state"], "iss": iss})
    resp.delete_cookie(_cookie_name("maskbox_consent", request), path="/", secure=_secure(request), httponly=True)
    return resp


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------


def _issue_pair(vconn, grant_id: str) -> tuple[str, str]:
    access = f"mbo_{secrets.token_urlsafe(32)}"
    refresh = f"mbr_{secrets.token_urlsafe(32)}"
    now = _now()
    vconn.executemany(
        "INSERT INTO oauth_tokens (token_hash, grant_id, kind, status, expires_at, created_at) VALUES (?, ?, ?, 'active', ?, ?)",
        [
            (_sha(access), grant_id, "access", _iso(now + timedelta(seconds=ACCESS_TTL)), _iso(now)),
            (_sha(refresh), grant_id, "refresh", _iso(now + timedelta(seconds=REFRESH_TTL)), _iso(now)),
        ],
    )
    vconn.execute("UPDATE oauth_grants SET last_used_at = ? WHERE id = ?", (_iso(now), grant_id))
    return access, refresh


def _token_response(access: str, refresh: str, packs: str) -> Response:
    return _no_store(
        JSONResponse(
            {
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TTL,
                "refresh_token": refresh,
                "scope": _scope_string(packs),
            }
        )
    )


def revoke_grant(grant_id: str) -> bool:
    with connect_vault_db() as vconn:
        cur = vconn.execute(
            "UPDATE oauth_grants SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", (_iso(_now()), grant_id)
        )
        vconn.execute("UPDATE oauth_tokens SET status = 'revoked' WHERE grant_id = ?", (grant_id,))
    _publish()
    return cur.rowcount > 0


def revoke_all_grants() -> int:
    """Panic lock: every OAuth connection loses access at once."""
    _CODES.clear()
    _PENDING.clear()
    with connect_vault_db() as vconn:
        cur = vconn.execute("UPDATE oauth_grants SET revoked_at = ? WHERE revoked_at IS NULL", (_iso(_now()),))
        vconn.execute("UPDATE oauth_tokens SET status = 'revoked'")
    return cur.rowcount


def active_access_tokens() -> list[dict[str, Any]]:
    """Hashes the MCP server may accept, with pack scope, expiry and audience."""
    with connect_vault_db() as vconn:
        rows = vconn.execute(
            "SELECT t.token_hash, t.expires_at, g.allowed_packs, g.resource, g.created_at FROM oauth_tokens t "
            "JOIN oauth_grants g ON g.id = t.grant_id "
            "WHERE t.kind = 'access' AND t.status = 'active' AND g.revoked_at IS NULL"
        ).fetchall()
    return [dict(r) for r in rows if not _expired(r["expires_at"])]


def _verify_pkce(verifier: str, challenge: str) -> bool:
    if not VERIFIER_RE.match(verifier):
        return False
    computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


@router.post("/oauth/token")
async def token(request: Request) -> Response:
    form = _form(await request.body())
    grant_type = _first(form, "grant_type")
    client_id = _first(form, "client_id")
    resource = _first(form, "resource")
    if resource and _norm_url(resource) != _norm_url(expected_resource()):
        return _oauth_error("invalid_target", "Unknown resource.")

    if grant_type == "authorization_code":
        code_hash = _sha(_first(form, "code"))
        entry = _CODES.get(code_hash)
        if not entry:
            return _oauth_error("invalid_grant", "Unknown or expired code.")
        if entry["used"]:
            # A replayed code means it leaked: kill everything it produced.
            if entry["grant_id"]:
                revoke_grant(entry["grant_id"])
            _CODES.pop(code_hash, None)
            return _oauth_error("invalid_grant", "Code already used.")
        if entry["expires"] < time.time():
            _CODES.pop(code_hash, None)
            return _oauth_error("invalid_grant", "Code expired.")
        if client_id != entry["client_id"] or _first(form, "redirect_uri") != entry["redirect_uri"]:
            return _oauth_error("invalid_grant", "client_id or redirect_uri does not match the authorization request.")
        if resource and _norm_url(resource) != _norm_url(entry["resource"]):
            return _oauth_error("invalid_target", "resource does not match the authorization request.")
        if not _verify_pkce(_first(form, "code_verifier"), entry["challenge"]):
            _CODES.pop(code_hash, None)  # no second guesses
            return _oauth_error("invalid_grant", "PKCE verification failed.")

        grant_id = secrets.token_hex(8)
        with connect_vault_db() as vconn:
            vconn.execute(
                "INSERT INTO oauth_grants (id, client_id, client_name, allowed_packs, resource, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (grant_id, entry["client_id"], entry["client_name"], entry["packs"], entry["resource"], _iso(_now())),
            )
            access, refresh = _issue_pair(vconn, grant_id)
        entry["used"] = True
        entry["grant_id"] = grant_id
        _publish(locked=False)
        return _token_response(access, refresh, entry["packs"])

    if grant_type == "refresh_token":
        presented = _sha(_first(form, "refresh_token"))
        with connect_vault_db() as vconn:
            row = vconn.execute(
                "SELECT t.status, t.expires_at, t.grant_id, g.client_id, g.allowed_packs, g.revoked_at "
                "FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id "
                "WHERE t.token_hash = ? AND t.kind = 'refresh'",
                (presented,),
            ).fetchone()
        if not row or row["revoked_at"]:
            return _oauth_error("invalid_grant", "Unknown or revoked refresh token.")
        if row["status"] == "rotated":
            # Reuse of an old refresh token: someone else has a copy. Revoke the whole grant.
            revoke_grant(row["grant_id"])
            return _oauth_error("invalid_grant", "Refresh token reuse detected; this connection was revoked.")
        if row["status"] != "active" or _expired(row["expires_at"]):
            return _oauth_error("invalid_grant", "Refresh token expired.")
        if client_id != row["client_id"]:
            return _oauth_error("invalid_grant", "client_id does not match.")
        with connect_vault_db() as vconn:
            vconn.execute("UPDATE oauth_tokens SET status = 'rotated' WHERE token_hash = ?", (presented,))
            access, refresh = _issue_pair(vconn, row["grant_id"])
        _publish()
        return _token_response(access, refresh, row["allowed_packs"])

    return _oauth_error("unsupported_grant_type", "Use authorization_code or refresh_token.")


@router.post("/oauth/revoke")
async def revoke(request: Request) -> Response:
    digest = _sha(_first(_form(await request.body()), "token"))
    with connect_vault_db() as vconn:
        row = vconn.execute("SELECT kind, grant_id FROM oauth_tokens WHERE token_hash = ?", (digest,)).fetchone()
        if row and row["kind"] == "access":
            vconn.execute("UPDATE oauth_tokens SET status = 'revoked' WHERE token_hash = ?", (digest,))
    if row and row["kind"] == "refresh":
        revoke_grant(row["grant_id"])
    elif row:
        _publish()
    # RFC 7009: answer 200 whether or not the token existed.
    return _no_store(Response(status_code=200))


# ---------------------------------------------------------------------------
# Dashboard: connected OAuth apps
# ---------------------------------------------------------------------------


@router.get("/api/oauth/clients")
def list_oauth_clients() -> dict[str, Any]:
    with connect_vault_db() as vconn:
        rows = vconn.execute(
            "SELECT id, client_id, client_name, allowed_packs, created_at, last_used_at, revoked_at "
            "FROM oauth_grants ORDER BY created_at DESC"
        ).fetchall()
    return {"clients": [{**dict(r), "revoked": bool(r["revoked_at"])} for r in rows]}


@router.post("/api/oauth/clients/{grant_id}/revoke")
def revoke_oauth_client(grant_id: str) -> dict[str, Any]:
    if not revoke_grant(grant_id):
        raise HTTPException(status_code=404, detail="Connection not found.")
    return {"revoked": True, "id": grant_id}


# ---------------------------------------------------------------------------
# Hosted-mode owner login
# ---------------------------------------------------------------------------


def hash_password(password: str, salt: bytes | None = None, n: int = 2**15, r: int = 8, p: int = 1) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    # ":" not "$": docker compose and shells would expand "$" in env values.
    return f"scrypt:{n}:{r}:{p}:{salt.hex()}:{dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt_hex, dk_hex = encoded.split(":")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p),
            maxmem=128 * 1024 * 1024, dklen=len(dk_hex) // 2,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), dk_hex)


def _cred_fp() -> str:
    # Changing MASKBOX_OWNER_PASSWORD_HASH ends every existing session.
    return _sha(os.getenv("MASKBOX_OWNER_PASSWORD_HASH", "").strip())[:16]


def owner_logged_in(request: Request) -> bool:
    raw = request.cookies.get(_cookie_name("maskbox_owner", request))
    if not raw:
        return False
    with connect_vault_db() as vconn:
        row = vconn.execute(
            "SELECT cred_fp, expires_at FROM owner_sessions WHERE session_hash = ?", (_sha(raw),)
        ).fetchone()
    return bool(row) and row["cred_fp"] == _cred_fp() and not _expired(row["expires_at"])


LOGIN_WINDOW = 900
LOGIN_FAILS_PER_CLIENT = 10
LOGIN_FAILS_GLOBAL = 100
GLOBAL_THROTTLE = 10  # seconds between attempts once the global cap is reached
LOGIN_FAILS_MAX_KEYS = 10_000
_GLOBAL_KEY = "*"


def _client_key(request: Request) -> str:
    """Peer address, unless exactly one proxy header is configured as trusted.

    MASKBOX_TRUSTED_IP_HEADER names the single header the deployment's own proxy
    overwrites (X-Forwarded-For behind Caddy, Fly-Client-IP on Fly). Any other
    header is client-controlled and ignored.
    """
    name = os.getenv("MASKBOX_TRUSTED_IP_HEADER", "").strip()
    if name:
        # The proxy closest to us appends last; earlier entries can be forged.
        value = request.headers.get(name, "").split(",")[-1].strip()
        if value:
            return value
    return request.client.host if request.client else "?"


def _recent_fails(key: str, now: float) -> list[float]:
    window = [t for t in _LOGIN_FAILS.get(key, []) if t > now - LOGIN_WINDOW]
    if window:
        _LOGIN_FAILS[key] = window
    else:
        _LOGIN_FAILS.pop(key, None)
    return window


def _record_fail(key: str, now: float) -> None:
    if key not in _LOGIN_FAILS and len(_LOGIN_FAILS) >= LOGIN_FAILS_MAX_KEYS:
        for stale in [k for k, v in _LOGIN_FAILS.items() if not v or v[-1] <= now - LOGIN_WINDOW]:
            _LOGIN_FAILS.pop(stale, None)
        while len(_LOGIN_FAILS) >= LOGIN_FAILS_MAX_KEYS:
            # Evict the client whose last failure is oldest (never the global counter).
            oldest = min((k for k in _LOGIN_FAILS if k != _GLOBAL_KEY), key=lambda k: _LOGIN_FAILS[k][-1])
            _LOGIN_FAILS.pop(oldest, None)
    _LOGIN_FAILS.setdefault(key, []).append(now)
    glob = _LOGIN_FAILS.setdefault(_GLOBAL_KEY, [])
    glob.append(now)
    del glob[: max(0, len(glob) - LOGIN_FAILS_GLOBAL)]


def _login_page(next_path: str, error: str = "", status: int = 200) -> HTMLResponse:
    msg = f"<p class='err' role='alert'>{html.escape(error)}</p>" if error else ""
    body = (
        "<h1>Sign in to maskbox</h1>"
        "<p>This is the owner sign-in for this hosted vault. It is not your vault passphrase, "
        "which never leaves your browser.</p>"
        f"{msg}<form method='post' action='/owner/login'>"
        f"<input type='hidden' name='next' value='{html.escape(next_path)}'>"
        "<label for='pw' class='fine'>Owner password</label>"
        "<input id='pw' type='password' name='password' autocomplete='current-password' required autofocus>"
        "<div class='row'><button class='btn primary'>Sign in</button></div></form>"
    )
    return _page("Sign in", body, status=status)


@router.get("/owner/login")
def owner_login_form(request: Request, next: str = "/") -> Response:
    if not hosted():
        return RedirectResponse("/", status_code=303)
    return _login_page(_safe_next(next))


@router.post("/owner/login")
async def owner_login(request: Request) -> Response:
    if not hosted():
        return RedirectResponse("/", status_code=303)
    form = _form(await request.body())
    next_path = _safe_next(_first(form, "next"))
    if not _same_origin(request):
        return _login_page(next_path, "Cross-site request blocked.", 403)
    key = _client_key(request)
    now = time.time()
    # Per client: hard lockout. Global: past the cap, one attempt per GLOBAL_THROTTLE seconds,
    # so rotating addresses can't buy fast guesses but also can't lock the owner out for good.
    if len(_recent_fails(key, now)) >= LOGIN_FAILS_PER_CLIENT:
        return _login_page(next_path, "Too many attempts. Try again in 15 minutes.", 429)
    glob = _recent_fails(_GLOBAL_KEY, now)
    if len(glob) >= LOGIN_FAILS_GLOBAL and now - max(glob) < GLOBAL_THROTTLE:
        return _login_page(next_path, "Too many attempts right now. Wait a few seconds and try again.", 429)
    ok = await run_in_threadpool(
        verify_password, _first(form, "password"), os.getenv("MASKBOX_OWNER_PASSWORD_HASH", "").strip()
    )
    if not ok:
        _record_fail(key, time.time())
        return _login_page(next_path, "Wrong password.", 401)
    _LOGIN_FAILS.pop(key, None)

    raw = secrets.token_urlsafe(32)
    now = _now()
    with connect_vault_db() as vconn:
        vconn.execute("DELETE FROM owner_sessions WHERE expires_at < ?", (_iso(now),))
        vconn.execute(
            "INSERT INTO owner_sessions (session_hash, cred_fp, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (_sha(raw), _cred_fp(), _iso(now + timedelta(seconds=SESSION_TTL)), _iso(now)),
        )
    resp = RedirectResponse(next_path, status_code=303)
    # Lax, not Strict: the OAuth consent page is reached by a top-level redirect from the AI app.
    resp.set_cookie(
        _cookie_name("maskbox_owner", request), raw, max_age=SESSION_TTL,
        httponly=True, secure=_secure(request), samesite="lax", path="/",
    )
    return resp


@router.post("/owner/logout")
async def owner_logout(request: Request) -> Response:
    if not _same_origin(request):
        return JSONResponse(status_code=403, content={"detail": "Cross-site request blocked."})
    raw = request.cookies.get(_cookie_name("maskbox_owner", request))
    if raw:
        with connect_vault_db() as vconn:
            vconn.execute("DELETE FROM owner_sessions WHERE session_hash = ?", (_sha(raw),))
    resp = RedirectResponse("/owner/login", status_code=303)
    resp.delete_cookie(_cookie_name("maskbox_owner", request), path="/", secure=_secure(request), httponly=True)
    return resp


if __name__ == "__main__":
    import getpass
    import sys

    if sys.argv[1:] != ["hash-password"]:
        sys.exit("usage: python -m vault_api.oauth hash-password")
    first = getpass.getpass("Owner password (12+ chars, not your vault passphrase): ")
    if len(first) < 12 or first != getpass.getpass("Again: "):
        sys.exit("Passwords must match and be at least 12 characters.")
    print(hash_password(first))
