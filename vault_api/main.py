"""maskbox Vault API (FastAPI).

Serves:
- Zero-knowledge vault endpoints (stores ciphertext only in vault.db)
- AI-safe alias metadata endpoints (writes safe metadata to aliases.db)
- TTL expiry sweep, MCP token management, Panic Revoke, encrypted backup export/import
- "What the AI Saw" audit log reader (reads mcp_audit.jsonl written by mcp_server)
- Static web/ PWA dashboard at /
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, model_validator

from . import oauth
from .db import (
    ACCESS_FILE_PATH,
    ALIASES_DB_PATH,
    AUDIT_LOG_PATH,
    BASE_DIR,
    KDF_EXTRA_COLUMNS,
    VAULT_DB_PATH,
    connect_aliases_db,
    connect_vault_db,
    ensure_parent_dirs,
    init_databases,
)

WEB_DIR = BASE_DIR / "web"
TOKEN_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{0,48}$")
PACK_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
ALLOWED_STYLES = {"neutral", "formal", "casual", "concise", "warm", "firm"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).isoformat().replace("+00:00", "Z")


def normalize_token(raw: str) -> str:
    cleaned = raw.strip().upper()
    if cleaned.startswith("[[") and cleaned.endswith("]]"):
        cleaned = cleaned[2:-2].strip()
    cleaned = re.sub(r"\s+", "_", cleaned)
    if not TOKEN_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail=(
                "Token must be 1-49 chars using A-Z, 0-9, underscore, or hyphen "
                "(e.g. LANDLORD or [[LANDLORD]])."
            ),
        )
    return f"[[{cleaned}]]"


def normalize_pack(raw: str) -> str:
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"\s+", "-", cleaned)
    if not cleaned:
        return "general"
    if not PACK_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Pack must be 1-32 lowercase chars (a-z, 0-9, hyphen, underscore).",
        )
    return cleaned


def is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        return dt <= utc_now()
    except ValueError:
        return False


def sweep_expired_aliases() -> int:
    """Purge expired TTL burner contexts from both aliases.db and vault.db."""
    expired_tokens: list[str] = []
    with connect_aliases_db() as aconn:
        rows = aconn.execute(
            "SELECT token, expires_at FROM aliases WHERE expires_at IS NOT NULL"
        ).fetchall()
        for row in rows:
            if is_expired(row["expires_at"]):
                expired_tokens.append(row["token"])
        if expired_tokens:
            aconn.executemany(
                "DELETE FROM aliases WHERE token = ?", [(t,) for t in expired_tokens]
            )
            aconn.executemany(
                "DELETE FROM proposed_notes WHERE token = ?", [(t,) for t in expired_tokens]
            )
    if expired_tokens:
        with connect_vault_db() as vconn:
            vconn.executemany(
                "DELETE FROM vault_secrets WHERE token = ?", [(t,) for t in expired_tokens]
            )
    return len(expired_tokens)


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


KdfAlgo = Literal["PBKDF2-SHA256", "argon2id"]
KDF_EXTRA_FIELDS = tuple(col for col, _ in KDF_EXTRA_COLUMNS)


def _check_kdf(m: BaseModel, prefix: str) -> None:
    """Refuse wraps weaker than the floors below. The browser picks the params; this stops a
    buggy or test client from storing a vault that is cheap to brute-force."""
    algo = getattr(m, f"{prefix}kdf_algo")
    t = getattr(m, f"{prefix}kdf_iterations")
    if algo == "PBKDF2-SHA256":
        if t is None or not 100_000 <= t <= 5_000_000:
            raise ValueError("PBKDF2 needs 100,000 to 5,000,000 iterations.")
        return
    mem = getattr(m, f"{prefix}kdf_memory_kib")
    par = getattr(m, f"{prefix}kdf_parallelism")
    # OWASP minimum is 19 MiB, t=2. The e2e suite runs the server with this flag to use tiny params.
    min_mem, min_t = (8, 1) if os.getenv("MASKBOX_ALLOW_TEST_KDF") == "1" else (19 * 1024, 2)
    if None in (t, mem, par) or not (
        min_mem <= mem <= 1024 * 1024 and min_t <= t <= 10 and 1 <= par <= 4 and mem >= 8 * par
    ):
        raise ValueError("Argon2id needs at least 19 MiB of memory and 2 passes (the OWASP minimum).")


class _KdfChecked(BaseModel):
    @model_validator(mode="after")
    def _kdf_strength(self):
        for prefix in ("", "recovery_"):
            if getattr(self, f"{prefix}kdf_algo", None):
                _check_kdf(self, prefix)
        return self


class VaultSetupRequest(_KdfChecked):
    kdf_algo: KdfAlgo = "PBKDF2-SHA256"
    kdf_iterations: int
    kdf_memory_kib: int | None = None
    kdf_parallelism: int | None = None
    kdf_salt_b64: str
    wrapped_dek_b64: str
    wrapped_dek_iv_b64: str
    # NULL recovery KDF fields: an older vault, whose recovery wrap used the passphrase's KDF.
    recovery_kdf_algo: KdfAlgo | None = None
    recovery_kdf_iterations: int | None = None
    recovery_kdf_memory_kib: int | None = None
    recovery_kdf_parallelism: int | None = None
    recovery_salt_b64: str | None = None
    recovery_wrapped_dek_b64: str | None = None
    recovery_wrapped_dek_iv_b64: str | None = None
    is_demo: bool = False


class PassphraseRotateRequest(_KdfChecked):
    kdf_algo: KdfAlgo = "PBKDF2-SHA256"
    kdf_iterations: int
    kdf_memory_kib: int | None = None
    kdf_parallelism: int | None = None
    kdf_salt_b64: str
    wrapped_dek_b64: str
    wrapped_dek_iv_b64: str


class RecoveryRewrapRequest(_KdfChecked):
    recovery_kdf_algo: KdfAlgo
    recovery_kdf_iterations: int
    recovery_kdf_memory_kib: int | None = None
    recovery_kdf_parallelism: int | None = None
    recovery_salt_b64: str
    recovery_wrapped_dek_b64: str
    recovery_wrapped_dek_iv_b64: str


class AliasUpsertRequest(BaseModel):
    token: str
    pack: str = "general"
    safe_note: str = Field(default="", max_length=2000)
    pronouns: str = Field(default="", max_length=64)
    style: str = "neutral"
    ratio_label: str = Field(default="", max_length=200)
    variants: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    ttl_hours: int | None = Field(default=None, ge=1, le=24 * 365)
    # Edit flow: keep the existing burner expiry instead of resetting it.
    preserve_expiry: bool = False
    # Client-side AES-256-GCM ciphertext bundle (server never sees plaintext!)
    ciphertext_b64: str
    iv_b64: str
    aad: str
    key_version: int = 1


class AliasImportItem(BaseModel):
    token: str
    pack: str = "general"
    safe_note: str = ""
    pronouns: str = ""
    style: str = "neutral"
    ratio_label: str = ""
    variants: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    expires_at: str | None = None
    ciphertext_b64: str
    iv_b64: str
    aad: str
    key_version: int = 1


class BackupImportRequest(BaseModel):
    format: Literal["maskbox-e2ee-v1"]
    vault_meta: VaultSetupRequest
    aliases: list[AliasImportItem]


class McpTokenCreateRequest(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    allowed_packs: str = "*"


class PreviewMcpRequest(BaseModel):
    tool: Literal["list_aliases", "get_alias", "search_context", "list_packs"] = "list_aliases"
    token: str | None = None
    query: str | None = None
    pack: str | None = None


class ProposedNoteCreateRequest(BaseModel):
    token: str
    proposed_note: str = Field(min_length=1, max_length=2000)
    reason: str = Field(default="", max_length=500)
    source: str = "mcp"


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    oauth.check_startup()
    ensure_parent_dirs()
    init_databases()
    sweep_expired_aliases()
    publish_mcp_access()
    yield


app = FastAPI(
    title="maskbox Vault API",
    version="0.2.0",
    description="Zero-knowledge Personal Alias Vault API with strict dual-SQLite isolation.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


DASHBOARD_CSP = (
    # 'wasm-unsafe-eval' lets the vendored Argon2id WebAssembly compile; it does not allow eval().
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; connect-src 'self'; worker-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)


WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
TRUSTED_ORIGINS = {
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
}


@app.middleware("http")
async def csrf_guard(request, call_next):
    """Block cross-site writes (a drive-by form or text/plain POST could wipe the vault).

    Every state-changing /api call must carry X-Maskbox: 1. Browsers only send a custom
    header cross-origin after a CORS preflight, which other sites fail. A present Origin
    must also be this server or a trusted dev origin.
    """
    if request.method in WRITE_METHODS and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin and origin != "null":
            own = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if origin != own and origin not in TRUSTED_ORIGINS and origin != oauth.public_url():
                return JSONResponse(status_code=403, content={"detail": "Cross-site request blocked."})
        elif origin == "null":
            return JSONResponse(status_code=403, content={"detail": "Cross-site request blocked."})
        if request.headers.get("x-maskbox") != "1":
            return JSONResponse(status_code=403, content={"detail": "Missing X-Maskbox header."})
    return await call_next(request)


OAUTH_CORS_PATHS = ("/.well-known/oauth-authorization-server", "/oauth/register", "/oauth/token", "/oauth/revoke")


API_DOC_PATHS = {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}


@app.middleware("http")
async def owner_guard(request, call_next):
    """Hosted mode: the dashboard API and page need the owner's session cookie."""
    if oauth.hosted() and not oauth.owner_logged_in(request):
        path = request.url.path
        if path.startswith("/api/"):
            return JSONResponse(status_code=401, content={"detail": "Sign in first.", "login_required": True})
        if path == "/":
            return RedirectResponse("/owner/login", status_code=303)
        if path in API_DOC_PATHS:
            return JSONResponse(status_code=401, content={"detail": "Sign in first.", "login_required": True})
    return await call_next(request)


@app.middleware("http")
async def oauth_cors(request, call_next):
    # Browser-based MCP clients call these cross-origin. They carry no cookies, so "*" is safe.
    if request.url.path not in OAUTH_CORS_PATHS:
        return await call_next(request)
    if request.method == "OPTIONS":
        response = Response(status_code=204)
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, MCP-Protocol-Version"
        response.headers["Access-Control-Max-Age"] = "600"
    else:
        response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = "*"
    if "access-control-allow-credentials" in response.headers:
        del response.headers["access-control-allow-credentials"]
    return response


@app.middleware("http")
async def security_headers(request, call_next):
    # Decrypted values only ever exist in this page, so lock it down: no third-party
    # scripts, no framing, no referrer leaking a #draft= handoff URL.
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", DASHBOARD_CSP)
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response


# ---------------------------------------------------------------------------
# Health & Info
# ---------------------------------------------------------------------------


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness only, no data: open in hosted mode for container and Fly health checks."""
    return {"status": "ok"}


@app.get("/api/health")
def health() -> dict[str, Any]:
    with connect_aliases_db() as aconn:
        active_aliases = aconn.execute("SELECT COUNT(*) FROM aliases").fetchone()[0]
    with connect_vault_db() as vconn:
        initialized = (
            vconn.execute("SELECT COUNT(*) FROM vault_meta WHERE id = 1").fetchone()[0] > 0
        )
        secret_rows = vconn.execute("SELECT COUNT(*) FROM vault_secrets").fetchone()[0]
    return {
        "status": "ok",
        "version": "0.2.0",
        "vault_initialized": initialized,
        "active_aliases": active_aliases,
        "encrypted_rows": secret_rows,
        "isolation": {
            "vault_db": VAULT_DB_PATH.name,
            "aliases_db": ALIASES_DB_PATH.name,
            "separate_files": VAULT_DB_PATH.resolve() != ALIASES_DB_PATH.resolve(),
            "mcp_server_vault_access": False,
        },
    }


# ---------------------------------------------------------------------------
# Vault Meta (KEK/DEK header — ciphertext only)
# ---------------------------------------------------------------------------


@app.get("/api/vault/meta")
def get_vault_meta() -> dict[str, Any]:
    with connect_vault_db() as vconn:
        row = vconn.execute("SELECT * FROM vault_meta WHERE id = 1").fetchone()
    if not row:
        return {"initialized": False}
    return {
        "initialized": True,
        "version": row["version"],
        "kdf_algo": row["kdf_algo"],
        "kdf_iterations": row["kdf_iterations"],
        "kdf_salt_b64": row["kdf_salt_b64"],
        "wrapped_dek_b64": row["wrapped_dek_b64"],
        "wrapped_dek_iv_b64": row["wrapped_dek_iv_b64"],
        "recovery_salt_b64": row["recovery_salt_b64"],
        "recovery_wrapped_dek_b64": row["recovery_wrapped_dek_b64"],
        "recovery_wrapped_dek_iv_b64": row["recovery_wrapped_dek_iv_b64"],
        **{k: row[k] for k in KDF_EXTRA_FIELDS},
        "is_demo": bool(row["is_demo"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _insert_vault_meta(vconn: sqlite3.Connection, m: VaultSetupRequest, now: str) -> None:
    cols = [c for c in VaultSetupRequest.model_fields if c != "is_demo"]
    vconn.execute(
        f"INSERT INTO vault_meta (id, version, {', '.join(cols)}, is_demo, created_at, updated_at) "
        f"VALUES (1, 1, {', '.join('?' * len(cols))}, ?, ?, ?)",
        (*(getattr(m, c) for c in cols), 1 if m.is_demo else 0, now, now),
    )


@app.post("/api/vault/setup", status_code=201)
def setup_vault(payload: VaultSetupRequest) -> dict[str, Any]:
    now = utc_iso()
    with connect_vault_db() as vconn:
        existing = vconn.execute("SELECT id FROM vault_meta WHERE id = 1").fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="Vault is already initialized. Reset it first if you want a new vault.",
            )
        _insert_vault_meta(vconn, payload, now)
    return {"initialized": True, "created_at": now, "is_demo": payload.is_demo}


@app.put("/api/vault/passphrase")
def rotate_passphrase(payload: PassphraseRotateRequest) -> dict[str, Any]:
    """Update only the KEK-wrapped DEK without re-encrypting alias rows."""
    now = utc_iso()
    with connect_vault_db() as vconn:
        existing = vconn.execute("SELECT id FROM vault_meta WHERE id = 1").fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Vault is not initialized.")
        # An older row's recovery wrap uses the passphrase KDF; pin it before that changes.
        vconn.execute(
            """
            UPDATE vault_meta
               SET recovery_kdf_algo = kdf_algo, recovery_kdf_iterations = kdf_iterations,
                   recovery_kdf_memory_kib = kdf_memory_kib, recovery_kdf_parallelism = kdf_parallelism
             WHERE id = 1 AND recovery_kdf_algo IS NULL
            """
        )
        _update_vault_meta(vconn, payload, now)
    return {"updated": True, "updated_at": now}


@app.put("/api/vault/recovery")
def rewrap_recovery(payload: RecoveryRewrapRequest) -> dict[str, Any]:
    """Replace the recovery-key wrap of the same DEK (used to move it from PBKDF2 to Argon2id)."""
    now = utc_iso()
    with connect_vault_db() as vconn:
        if not vconn.execute("SELECT id FROM vault_meta WHERE id = 1").fetchone():
            raise HTTPException(status_code=404, detail="Vault is not initialized.")
        _update_vault_meta(vconn, payload, now)
    return {"updated": True, "updated_at": now}


def _update_vault_meta(vconn: sqlite3.Connection, payload: BaseModel, now: str) -> None:
    fields = payload.model_dump()
    sets = ", ".join(f"{k} = ?" for k in fields)
    vconn.execute(f"UPDATE vault_meta SET {sets}, updated_at = ? WHERE id = 1", (*fields.values(), now))


@app.post("/api/vault/reset")
def reset_vault() -> dict[str, Any]:
    """Wipe both databases (used for resetting demo or starting fresh locally)."""
    with connect_vault_db() as vconn:
        vconn.execute("DELETE FROM vault_secrets")
        vconn.execute("DELETE FROM mcp_tokens")
        for table in ("oauth_tokens", "oauth_grants", "oauth_clients", "owner_sessions"):
            vconn.execute(f"DELETE FROM {table}")
        vconn.execute("DELETE FROM vault_meta")
    with connect_aliases_db() as aconn:
        aconn.execute("DELETE FROM aliases")
        aconn.execute("DELETE FROM proposed_notes")
    publish_mcp_access(locked=False)
    return {"reset": True}


# ---------------------------------------------------------------------------
# Aliases CRUD (Split across aliases.db + vault.db)
# ---------------------------------------------------------------------------


def proposals_log_path() -> Path:
    override = os.getenv("MASKBOX_PROPOSALS_LOG")
    if override:
        return Path(override)
    return AUDIT_LOG_PATH.parent / "mcp_proposals.jsonl"


def atomic_write_text(path: Path, text: str) -> None:
    """Write via a temp file in the same directory, fsync, then rename over the target.

    The MCP server re-reads these files on every call; it must never see half a file.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(50):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                # Windows refuses to replace a file another process has open; retry briefly.
                if attempt == 49:
                    raise
                time.sleep(0.01)
    finally:
        tmp.unlink(missing_ok=True)


def publish_mcp_access(locked: bool | None = None) -> None:
    """Write token hashes and the panic lock to a file the MCP server can read.

    The file never contains raw tokens or vault rows. mcp_server mounts it read-only.
    """
    ensure_parent_dirs()
    with connect_vault_db() as vconn:
        rows = vconn.execute(
            "SELECT token_hash, allowed_packs, revoked, created_at FROM mcp_tokens ORDER BY created_at"
        ).fetchall()

    oauth_rows = oauth.active_access_tokens()
    if locked is None:
        if rows:
            locked = all(bool(r["revoked"]) for r in rows) and not oauth_rows
        else:
            locked = False

    document = {
        "updated_at": utc_iso(),
        "locked": bool(locked),
        "tokens": [
            {
                "token_hash": row["token_hash"],
                "allowed_packs": row["allowed_packs"],
                "revoked": bool(row["revoked"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
        + [
            # OAuth access tokens: same hash lookup, plus expiry and the audience they were issued for.
            {
                "token_hash": row["token_hash"],
                "allowed_packs": row["allowed_packs"],
                "revoked": False,
                "created_at": row["created_at"],
                "kind": "oauth",
                "scope": oauth.SCOPE,
                "expires_at": row["expires_at"],
                "resource": row["resource"],
            }
            for row in oauth_rows
        ],
    }
    atomic_write_text(ACCESS_FILE_PATH, json.dumps(document, indent=2))


def ingest_mcp_proposals() -> int:
    """Pull append-only note suggestions written by the MCP server into the review queue."""
    path = proposals_log_path()
    if not path.exists():
        return 0
    inserted = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    with connect_aliases_db() as aconn:
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            proposal_id = str(item.get("id") or "").strip()
            token = str(item.get("token") or "").strip()
            note = str(item.get("proposed_note") or "").strip()
            if not proposal_id or not token or not note:
                continue
            source = f"mcp:{proposal_id}"
            exists = aconn.execute(
                "SELECT id FROM proposed_notes WHERE source = ?", (source,)
            ).fetchone()
            if exists:
                continue
            alias = aconn.execute(
                "SELECT token FROM aliases WHERE token = ?", (token,)
            ).fetchone()
            if not alias:
                continue
            created_at = str(item.get("created_at") or utc_iso())
            reason = str(item.get("reason") or "")[:500]
            aconn.execute(
                """
                INSERT INTO proposed_notes (token, proposed_note, reason, source, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', ?)
                """,
                (token, note[:2000], reason, source, created_at),
            )
            inserted += 1
    return inserted


def _serialize_alias(arow: sqlite3.Row, vrow: sqlite3.Row | None) -> dict[str, Any]:
    return {
        "token": arow["token"],
        "pack": arow["pack"],
        "safe_note": arow["safe_note"],
        "pronouns": arow["pronouns"],
        "style": arow["style"],
        "ratio_label": arow["ratio_label"],
        "variants": json.loads(arow["variants_json"] or "[]"),
        "tags": json.loads(arow["tags_json"] or "[]"),
        "expires_at": arow["expires_at"],
        "created_at": arow["created_at"],
        "updated_at": arow["updated_at"],
        # Encrypted payload from vault.db (never exposed to mcp_server)
        "ciphertext_b64": vrow["ciphertext_b64"] if vrow else None,
        "iv_b64": vrow["iv_b64"] if vrow else None,
        "aad": vrow["aad"] if vrow else None,
        "key_version": vrow["key_version"] if vrow else 1,
    }


@app.get("/api/aliases")
def list_aliases(pack: str | None = Query(default=None)) -> dict[str, Any]:
    swept = sweep_expired_aliases()
    with connect_aliases_db() as aconn:
        if pack and pack != "all":
            arows = aconn.execute(
                "SELECT * FROM aliases WHERE pack = ? ORDER BY pack, token",
                (normalize_pack(pack),),
            ).fetchall()
        else:
            arows = aconn.execute(
                "SELECT * FROM aliases ORDER BY pack, token"
            ).fetchall()

    with connect_vault_db() as vconn:
        vrows = vconn.execute("SELECT * FROM vault_secrets").fetchall()
        secret_map = {r["token"]: r for r in vrows}

    items = [_serialize_alias(r, secret_map.get(r["token"])) for r in arows]
    packs = sorted({r["pack"] for r in arows})
    if pack and pack != "all":
        with connect_aliases_db() as aconn:
            packs = [
                r["pack"]
                for r in aconn.execute("SELECT DISTINCT pack FROM aliases ORDER BY pack").fetchall()
            ]
    return {"aliases": items, "packs": packs, "swept_expired": swept}


@app.post("/api/aliases", status_code=201)
def create_alias(payload: AliasUpsertRequest) -> dict[str, Any]:
    return _upsert_alias(payload, allow_overwrite=False)


@app.put("/api/aliases/{token}")
def update_alias(token: str, payload: AliasUpsertRequest) -> dict[str, Any]:
    norm = normalize_token(token)
    payload.token = norm
    return _upsert_alias(payload, allow_overwrite=True)


def _upsert_alias(payload: AliasUpsertRequest, allow_overwrite: bool) -> dict[str, Any]:
    norm_token = normalize_token(payload.token)
    norm_pack = normalize_pack(payload.pack)
    style = payload.style.strip().lower()
    if style not in ALLOWED_STYLES:
        style = "neutral"

    # AAD must bind to alias_token to prevent ciphertext swapping across aliases
    expected_aad_prefix = f"{norm_token}:"
    if not payload.aad.startswith(expected_aad_prefix):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid AAD binding. Expected prefix '{expected_aad_prefix}'.",
        )

    now = utc_iso()
    clean_variants = sorted({v.strip().lower() for v in payload.variants if v.strip()})
    clean_tags = sorted({t.strip().lower() for t in payload.tags if t.strip()})

    with connect_aliases_db() as aconn:
        existing = aconn.execute(
            "SELECT token, created_at, expires_at FROM aliases WHERE token = ?", (norm_token,)
        ).fetchone()
        if existing and not allow_overwrite:
            raise HTTPException(
                status_code=409,
                detail=f"Alias {norm_token} already exists.",
            )
        created_at = existing["created_at"] if existing else now
        if payload.preserve_expiry and existing:
            expires_at = existing["expires_at"]
        elif payload.ttl_hours:
            expires_at = utc_iso(utc_now() + timedelta(hours=payload.ttl_hours))
        else:
            expires_at = None

        # Write ciphertext FIRST to vault.db so aliases.db never points to a missing secret
        with connect_vault_db() as vconn:
            vconn.execute(
                """
                INSERT INTO vault_secrets (token, ciphertext_b64, iv_b64, aad, key_version, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(token) DO UPDATE SET
                    ciphertext_b64 = excluded.ciphertext_b64,
                    iv_b64 = excluded.iv_b64,
                    aad = excluded.aad,
                    key_version = excluded.key_version,
                    updated_at = excluded.updated_at
                """,
                (
                    norm_token,
                    payload.ciphertext_b64,
                    payload.iv_b64,
                    payload.aad,
                    payload.key_version,
                    now,
                ),
            )

        aconn.execute(
            """
            INSERT INTO aliases (
                token, pack, safe_note, pronouns, style, ratio_label,
                variants_json, tags_json, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(token) DO UPDATE SET
                pack = excluded.pack,
                safe_note = excluded.safe_note,
                pronouns = excluded.pronouns,
                style = excluded.style,
                ratio_label = excluded.ratio_label,
                variants_json = excluded.variants_json,
                tags_json = excluded.tags_json,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at
            """,
            (
                norm_token,
                norm_pack,
                payload.safe_note.strip(),
                payload.pronouns.strip(),
                style,
                payload.ratio_label.strip(),
                json.dumps(clean_variants),
                json.dumps(clean_tags),
                expires_at,
                created_at,
                now,
            ),
        )

        arow = aconn.execute("SELECT * FROM aliases WHERE token = ?", (norm_token,)).fetchone()
    with connect_vault_db() as vconn:
        vrow = vconn.execute(
            "SELECT * FROM vault_secrets WHERE token = ?", (norm_token,)
        ).fetchone()
    return _serialize_alias(arow, vrow)


@app.delete("/api/aliases/{token}")
def delete_alias(token: str) -> dict[str, Any]:
    norm_token = normalize_token(token)
    with connect_aliases_db() as aconn:
        cur = aconn.execute("DELETE FROM aliases WHERE token = ?", (norm_token,))
        aconn.execute("DELETE FROM proposed_notes WHERE token = ?", (norm_token,))
    with connect_vault_db() as vconn:
        vconn.execute("DELETE FROM vault_secrets WHERE token = ?", (norm_token,))
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail=f"Alias {norm_token} not found.")
    return {"deleted": True, "token": norm_token}


@app.post("/api/aliases/sweep")
def manual_sweep() -> dict[str, Any]:
    count = sweep_expired_aliases()
    return {"swept_expired": count}


# ---------------------------------------------------------------------------
# Proposed Notes Queue (read-only MCP safety workflow)
# ---------------------------------------------------------------------------


@app.get("/api/proposed")
def list_proposed_notes(status: str = "pending") -> dict[str, Any]:
    ingest_mcp_proposals()
    with connect_aliases_db() as aconn:
        rows = aconn.execute(
            "SELECT * FROM proposed_notes WHERE status = ? ORDER BY created_at DESC",
            (status,),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/proposed", status_code=201)
def create_proposed_note(payload: ProposedNoteCreateRequest) -> dict[str, Any]:
    norm_token = normalize_token(payload.token)
    now = utc_iso()
    with connect_aliases_db() as aconn:
        exists = aconn.execute(
            "SELECT token FROM aliases WHERE token = ?", (norm_token,)
        ).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail=f"Alias {norm_token} not found.")
        cur = aconn.execute(
            """
            INSERT INTO proposed_notes (token, proposed_note, reason, source, status, created_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
            """,
            (norm_token, payload.proposed_note.strip(), payload.reason.strip(), payload.source, now),
        )
        row = aconn.execute(
            "SELECT * FROM proposed_notes WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
    return dict(row)


@app.post("/api/proposed/{note_id}/approve")
def approve_proposed_note(note_id: int) -> dict[str, Any]:
    now = utc_iso()
    with connect_aliases_db() as aconn:
        row = aconn.execute(
            "SELECT * FROM proposed_notes WHERE id = ? AND status = 'pending'", (note_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Pending proposed note not found.")
        aconn.execute(
            "UPDATE aliases SET safe_note = ?, updated_at = ? WHERE token = ?",
            (row["proposed_note"], now, row["token"]),
        )
        aconn.execute(
            "UPDATE proposed_notes SET status = 'approved', reviewed_at = ? WHERE id = ?",
            (now, note_id),
        )
    return {"approved": True, "id": note_id, "token": row["token"]}


@app.post("/api/proposed/{note_id}/reject")
def reject_proposed_note(note_id: int) -> dict[str, Any]:
    now = utc_iso()
    with connect_aliases_db() as aconn:
        cur = aconn.execute(
            "UPDATE proposed_notes SET status = 'rejected', reviewed_at = ? WHERE id = ? AND status = 'pending'",
            (now, note_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Pending proposed note not found.")
    return {"rejected": True, "id": note_id}


# ---------------------------------------------------------------------------
# MCP Tokens & Panic Revoke
# ---------------------------------------------------------------------------


@app.get("/api/tokens")
def list_mcp_tokens() -> dict[str, Any]:
    with connect_vault_db() as vconn:
        rows = vconn.execute(
            "SELECT id, label, token_prefix, allowed_packs, revoked, created_at, revoked_at "
            "FROM mcp_tokens ORDER BY created_at DESC"
        ).fetchall()
    return {"tokens": [dict(r) for r in rows]}


@app.post("/api/tokens", status_code=201)
def create_mcp_token(payload: McpTokenCreateRequest) -> dict[str, Any]:
    raw_token = f"mbx_{secrets.token_urlsafe(24)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    token_id = secrets.token_hex(8)
    now = utc_iso()
    with connect_vault_db() as vconn:
        vconn.execute(
            """
            INSERT INTO mcp_tokens (id, label, token_hash, token_prefix, allowed_packs, revoked, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (token_id, payload.label.strip(), token_hash, raw_token[:10] + "…", payload.allowed_packs.strip() or "*", now),
        )
    publish_mcp_access(locked=False)
    # Secret returned ONCE on creation
    return {
        "id": token_id,
        "label": payload.label.strip(),
        "token": raw_token,
        "token_prefix": raw_token[:10] + "…",
        "allowed_packs": payload.allowed_packs.strip() or "*",
        "created_at": now,
    }


@app.post("/api/tokens/{token_id}/revoke")
def revoke_mcp_token(token_id: str) -> dict[str, Any]:
    """Revoke one MCP token (for a lost device or an app you stopped using)."""
    now = utc_iso()
    with connect_vault_db() as vconn:
        row = vconn.execute("SELECT revoked FROM mcp_tokens WHERE id = ?", (token_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Token not found.")
        vconn.execute(
            "UPDATE mcp_tokens SET revoked = 1, revoked_at = COALESCE(revoked_at, ?) WHERE id = ?",
            (now, token_id),
        )
    publish_mcp_access()
    return {"revoked": True, "id": token_id}


@app.post("/api/tokens/panic-revoke")
def panic_revoke_tokens() -> dict[str, Any]:
    """Immediately revoke every MCP token (stores revocation timestamp in control file too)."""
    now = utc_iso()
    with connect_vault_db() as vconn:
        cur = vconn.execute(
            "UPDATE mcp_tokens SET revoked = 1, revoked_at = ? WHERE revoked = 0",
            (now,),
        )
        revoked_count = cur.rowcount
    revoked_count += oauth.revoke_all_grants()

    control_file = AUDIT_LOG_PATH.parent / "mcp_control.json"
    atomic_write_text(control_file, json.dumps({"revoked_at": now}, indent=2))
    publish_mcp_access(locked=True)
    return {"revoked_count": revoked_count, "revoked_at": now}


# ---------------------------------------------------------------------------
# "What the AI Saw" Audit Log & Safe Preview
# ---------------------------------------------------------------------------


def _read_audit_entries(limit: int = 100) -> list[dict[str, Any]]:
    if not AUDIT_LOG_PATH.exists():
        return []
    entries: list[dict[str, Any]] = []
    try:
        lines = AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
            if len(entries) >= limit:
                break
    except OSError:
        return []
    return entries


@app.get("/api/audit")
def get_audit_log(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    return {
        "entries": _read_audit_entries(limit=limit),
        "audit_file": str(AUDIT_LOG_PATH.name),
    }


@app.delete("/api/audit")
def clear_audit_log() -> dict[str, Any]:
    if AUDIT_LOG_PATH.exists():
        AUDIT_LOG_PATH.write_text("", encoding="utf-8")
    return {"cleared": True}


@app.post("/api/audit/preview")
def preview_mcp_response(payload: PreviewMcpRequest) -> dict[str, Any]:
    """Execute the exact read-only query against aliases.db and append a preview audit event."""
    sweep_expired_aliases()
    with connect_aliases_db() as aconn:
        if payload.tool == "list_packs":
            rows = aconn.execute(
                "SELECT pack, COUNT(*) as count FROM aliases GROUP BY pack ORDER BY pack"
            ).fetchall()
            result: Any = {"packs": [{"pack": r["pack"], "active_aliases": r["count"]} for r in rows]}
        elif payload.tool == "get_alias":
            norm = normalize_token(payload.token or "")
            row = aconn.execute(
                "SELECT token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, expires_at "
                "FROM aliases WHERE token = ?",
                (norm,),
            ).fetchone()
            if not row:
                result = {"error": f"Alias {norm} not found or expired."}
            else:
                result = {
                    "token": row["token"],
                    "pack": row["pack"],
                    "safe_note": row["safe_note"],
                    "pronouns": row["pronouns"],
                    "style": row["style"],
                    "ratio_label": row["ratio_label"],
                    "variants": json.loads(row["variants_json"] or "[]"),
                    "tags": json.loads(row["tags_json"] or "[]"),
                    "expires_at": row["expires_at"],
                }
        elif payload.tool == "search_context":
            q = f"%{(payload.query or '').strip().lower()}%"
            if payload.pack and payload.pack != "all":
                rows = aconn.execute(
                    "SELECT token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, expires_at "
                    "FROM aliases WHERE pack = ? AND (LOWER(token) LIKE ? OR LOWER(safe_note) LIKE ? OR LOWER(tags_json) LIKE ?) "
                    "ORDER BY pack, token",
                    (normalize_pack(payload.pack), q, q, q),
                ).fetchall()
            else:
                rows = aconn.execute(
                    "SELECT token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, expires_at "
                    "FROM aliases WHERE LOWER(token) LIKE ? OR LOWER(safe_note) LIKE ? OR LOWER(tags_json) LIKE ? "
                    "ORDER BY pack, token",
                    (q, q, q),
                ).fetchall()
            result = {
                "aliases": [
                    {
                        "token": r["token"],
                        "pack": r["pack"],
                        "safe_note": r["safe_note"],
                        "pronouns": r["pronouns"],
                        "style": r["style"],
                        "ratio_label": r["ratio_label"],
                        "variants": json.loads(r["variants_json"] or "[]"),
                        "tags": json.loads(r["tags_json"] or "[]"),
                        "expires_at": r["expires_at"],
                    }
                    for r in rows
                ]
            }
        else:
            if payload.pack and payload.pack != "all":
                rows = aconn.execute(
                    "SELECT token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, expires_at "
                    "FROM aliases WHERE pack = ? ORDER BY pack, token",
                    (normalize_pack(payload.pack),),
                ).fetchall()
            else:
                rows = aconn.execute(
                    "SELECT token, pack, safe_note, pronouns, style, ratio_label, variants_json, tags_json, expires_at "
                    "FROM aliases ORDER BY pack, token"
                ).fetchall()
            result = {
                "aliases": [
                    {
                        "token": r["token"],
                        "pack": r["pack"],
                        "safe_note": r["safe_note"],
                        "pronouns": r["pronouns"],
                        "style": r["style"],
                        "ratio_label": r["ratio_label"],
                        "variants": json.loads(r["variants_json"] or "[]"),
                        "tags": json.loads(r["tags_json"] or "[]"),
                        "expires_at": r["expires_at"],
                    }
                    for r in rows
                ]
            }

    event = {
        "timestamp": utc_iso(),
        "source": "preview",
        "tool": payload.tool,
        "args": {k: v for k, v in payload.model_dump().items() if k != "tool" and v is not None},
        "allowed_packs": [payload.pack] if payload.pack and payload.pack != "all" else ["*"],
        "payload": result,
    }
    ensure_parent_dirs()
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")
    return event


# ---------------------------------------------------------------------------
# Encrypted .maskbox Backup Export / Import
# ---------------------------------------------------------------------------


@app.get("/api/backup/export")
def export_backup() -> JSONResponse:
    sweep_expired_aliases()
    with connect_vault_db() as vconn:
        meta = vconn.execute("SELECT * FROM vault_meta WHERE id = 1").fetchone()
        secrets_rows = vconn.execute("SELECT * FROM vault_secrets").fetchall()
        secret_map = {r["token"]: r for r in secrets_rows}

    if not meta:
        raise HTTPException(status_code=404, detail="Vault is not initialized.")

    with connect_aliases_db() as aconn:
        alias_rows = aconn.execute("SELECT * FROM aliases ORDER BY pack, token").fetchall()

    bundle = {
        "format": "maskbox-e2ee-v1",
        "exported_at": utc_iso(),
        "vault_meta": {
            "kdf_algo": meta["kdf_algo"],
            "kdf_iterations": meta["kdf_iterations"],
            "kdf_salt_b64": meta["kdf_salt_b64"],
            "wrapped_dek_b64": meta["wrapped_dek_b64"],
            "wrapped_dek_iv_b64": meta["wrapped_dek_iv_b64"],
            "recovery_salt_b64": meta["recovery_salt_b64"],
            "recovery_wrapped_dek_b64": meta["recovery_wrapped_dek_b64"],
            "recovery_wrapped_dek_iv_b64": meta["recovery_wrapped_dek_iv_b64"],
            **{k: meta[k] for k in KDF_EXTRA_FIELDS},
            "is_demo": bool(meta["is_demo"]),
        },
        "aliases": [
            _serialize_alias(r, secret_map.get(r["token"])) for r in alias_rows
        ],
    }
    return JSONResponse(
        content=bundle,
        headers={
            "Content-Disposition": f'attachment; filename="vault-{utc_now().strftime("%Y%m%d-%H%M")}.maskbox"'
        },
    )


@app.post("/api/backup/import")
def import_backup(bundle: BackupImportRequest) -> dict[str, Any]:
    now = utc_iso()
    with connect_vault_db() as vconn:
        vconn.execute("DELETE FROM vault_secrets")
        vconn.execute("DELETE FROM vault_meta")
        _insert_vault_meta(vconn, bundle.vault_meta, now)
        for item in bundle.aliases:
            norm = normalize_token(item.token)
            vconn.execute(
                """
                INSERT INTO vault_secrets (token, ciphertext_b64, iv_b64, aad, key_version, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (norm, item.ciphertext_b64, item.iv_b64, item.aad, item.key_version, now),
            )

    with connect_aliases_db() as aconn:
        aconn.execute("DELETE FROM aliases")
        for item in bundle.aliases:
            norm = normalize_token(item.token)
            aconn.execute(
                """
                INSERT INTO aliases (
                    token, pack, safe_note, pronouns, style, ratio_label,
                    variants_json, tags_json, expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    norm,
                    normalize_pack(item.pack),
                    item.safe_note,
                    item.pronouns,
                    item.style if item.style in ALLOWED_STYLES else "neutral",
                    item.ratio_label,
                    json.dumps(item.variants),
                    json.dumps(item.tags),
                    item.expires_at,
                    now,
                    now,
                ),
            )
    return {"imported": True, "alias_count": len(bundle.aliases)}


# ---------------------------------------------------------------------------
# MCP Config Helper
# ---------------------------------------------------------------------------


@app.get("/api/mcp/config")
def get_mcp_config() -> dict[str, Any]:
    server_script = str((BASE_DIR / "mcp_server" / "server.py").resolve())
    aliases_path = str(ALIASES_DB_PATH.resolve())
    audit_path = str(AUDIT_LOG_PATH.resolve())
    stdio_server = {
        "command": "python",
        "args": [server_script],
        "env": {
            "MASKBOX_ALIASES_DB": aliases_path,
            "MASKBOX_AUDIT_LOG": audit_path,
            "MASKBOX_ACCESS_FILE": str(ACCESS_FILE_PATH.resolve()),
            "MASKBOX_MCP_TOKEN": "PASTE_TOKEN_HERE",
            "MASKBOX_ALLOWED_PACKS": "*",
        },
    }
    # Where the streamable-http MCP server is reachable (docker-compose publishes :8001/mcp).
    http_endpoint = oauth.expected_resource()  # MASKBOX_MCP_RESOURCE, PUBLIC_URL/mcp or MCP_PUBLIC_URL
    return {
        "claude_desktop_config": {"mcpServers": {"maskbox": stdio_server}},
        "cursor_config": {"mcpServers": {"maskbox": stdio_server}},
        "http_endpoint": http_endpoint,
        "chatgpt_docs": "docs/CHATGPT-APP.md",
    }


# ---------------------------------------------------------------------------
# Static Web PWA
# ---------------------------------------------------------------------------


app.include_router(oauth.router)

if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(str(WEB_DIR / "index.html"))


DOCS_DIR = BASE_DIR / "docs"
DOC_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+\.md$")


@app.get("/project-docs/{name}")
def serve_project_doc(name: str) -> FileResponse:
    """Plain-text view of docs/*.md so the dashboard can link setup guides offline."""
    path = DOCS_DIR / name
    if not DOC_NAME_RE.match(name) or not path.is_file():
        raise HTTPException(status_code=404, detail="Document not found.")
    return FileResponse(str(path), media_type="text/plain; charset=utf-8")


@app.get("/sw.js")
def serve_service_worker() -> FileResponse:
    # Served from the root so the worker's scope covers the whole dashboard.
    return FileResponse(
        str(WEB_DIR / "sw.js"),
        media_type="text/javascript",
        headers={"Cache-Control": "no-cache"},
    )
