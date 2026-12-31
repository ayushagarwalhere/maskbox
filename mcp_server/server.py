"""maskbox strictly isolated read-only MCP server.

Hard isolation guarantees:
- Opens ONLY aliases.db in SQLite read-only mode (?mode=ro).
- Contains zero crypto logic and zero imports from the dashboard backend.
- Filters out expired TTL contexts on every query.
- Supports pack-level scoping via MASKBOX_ALLOWED_PACKS (comma-separated or "*").
- Logs every MCP request and returned payload to MASKBOX_AUDIT_LOG (JSONL)
  so the web dashboard can display "What the AI Saw".
- Speaks stdio (Claude Desktop / Cursor) and streamable HTTP at /mcp
  (ChatGPT Apps SDK), with one plain HTML widget served as a ui:// resource.
"""

from __future__ import annotations

import argparse
import contextvars
import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote, urlsplit

from mcp.server.mcpserver import Context, MCPServer
from mcp.types import ToolAnnotations

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("MASKBOX_DATA_DIR", str(BASE_DIR / "data")))
ALIASES_DB_PATH = Path(os.getenv("MASKBOX_ALIASES_DB", str(DATA_DIR / "aliases.db")))
AUDIT_LOG_PATH = Path(os.getenv("MASKBOX_AUDIT_LOG", str(DATA_DIR / "mcp_audit.jsonl")))
ACCESS_FILE_PATH = Path(os.getenv("MASKBOX_ACCESS_FILE", str(DATA_DIR / "mcp_access.json")))
WIDGET_PATH = Path(__file__).resolve().parent / "widget.html"
# Bump the version suffix whenever widget.html changes; ChatGPT caches templates by URI.
WIDGET_URI = "ui://widget/maskbox-cards-v2.html"
WIDGET_MIME = "text/html;profile=mcp-app"
# The one OAuth scope; pack limits ride on the token's allowed_packs, set on the consent screen.
OAUTH_SCOPE = "aliases:read"

# Set for the duration of one tool call when a bearer token narrows pack scope.
_TOKEN_PACKS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "maskbox_token_packs", default=None
)
# Bearer token from the HTTP Authorization header of the current MCP request.
_REQUEST_TOKEN: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "maskbox_request_token", default=None
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso() -> str:
    return _utc_now().isoformat().replace("+00:00", "Z")


def _allowed_packs() -> list[str] | None:
    override = _TOKEN_PACKS.get()
    if override is not None:
        if not override or override == ["*"]:
            return None
        return override
    raw = os.getenv("MASKBOX_ALLOWED_PACKS", "*").strip()
    if not raw or raw == "*":
        return None
    packs = [p.strip().lower() for p in raw.split(",") if p.strip()]
    return packs or None


def _proposals_path() -> Path:
    override = os.getenv("MASKBOX_PROPOSALS_LOG")
    if override:
        return Path(override)
    return AUDIT_LOG_PATH.parent / "mcp_proposals.jsonl"


# How long a parse failure may fall back to the last manifest that read cleanly.
MANIFEST_GRACE_SECONDS = 3.0
_LAST_GOOD: dict[str, Any] = {"path": None, "at": 0.0, "data": None}


def _load_access_manifest() -> tuple[str, dict[str, Any] | None]:
    """Return ("ok", data), ("missing", None) or ("unreadable", None).

    A file that exists but cannot be read or parsed is never treated as missing:
    it falls back to the last good copy for a few seconds, then denies.
    """
    path = ACCESS_FILE_PATH
    if not path.exists():
        return "missing", None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("access manifest is not an object")
    except (OSError, ValueError):
        last = _LAST_GOOD
        if last["path"] == str(path) and time.monotonic() - last["at"] <= MANIFEST_GRACE_SECONDS:
            return "ok", last["data"]
        return "unreadable", None
    _LAST_GOOD.update(path=str(path), at=time.monotonic(), data=data)
    return "ok", data


def _authorize() -> str | None:
    """Return an error string when this process must not read aliases.

    Fails closed. The only open path is explicit local open mode: no access file
    at all, not hosted, and no token configured or presented. An unreadable file
    always denies. Once tokens exist, every call must present one. Panic sets
    locked=true and marks those hashes revoked; the file is re-read on every call.
    """
    _TOKEN_PACKS.set(None)
    state, manifest = _load_access_manifest()
    if state == "unreadable":
        return "maskbox access list is unreadable right now; access denied. Try again."
    if state == "missing":
        if _local_open_mode():
            return None
        return (
            "maskbox access list not found; access denied. Start the vault API "
            "(it publishes the token list) or run in local open mode."
        )

    locked = bool(manifest.get("locked"))
    tokens = manifest.get("tokens") if isinstance(manifest.get("tokens"), list) else []
    active = [t for t in tokens if isinstance(t, dict) and not t.get("revoked")]
    # A per-request bearer header wins; the env token is the process-wide fallback
    # (stdio clients, and ChatGPT connectors that cannot send custom headers).
    presented = (_REQUEST_TOKEN.get() or os.getenv("MASKBOX_MCP_TOKEN", "")).strip()

    if not presented:
        if locked or active or _auth_required():
            return (
                "MCP access requires a maskbox token (Authorization: Bearer header "
                "or MASKBOX_MCP_TOKEN). Issue one in the dashboard."
            )
        return None

    digest = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    match = next(
        (t for t in tokens if isinstance(t, dict) and t.get("token_hash") == digest),
        None,
    )
    if locked or not match or match.get("revoked"):
        return "MCP token is unknown or revoked. Issue a new token in the dashboard."
    # OAuth access tokens carry an expiry and the MCP URL they were issued for (RFC 8707).
    if match.get("expires_at") and _is_expired(match["expires_at"]):
        return "MCP token has expired. Refresh it or reconnect the app."
    if match.get("resource") and _norm_url(str(match["resource"])) != _norm_url(_resource_url()):
        return "MCP token was issued for a different server."
    if match.get("kind") == "oauth" and OAUTH_SCOPE not in str(match.get("scope", "")).split():
        return "MCP token lacks the aliases:read scope."

    packs_raw = str(match.get("allowed_packs") or "*").strip()
    if not packs_raw or packs_raw == "*":
        _TOKEN_PACKS.set(["*"])
    else:
        packs = [p.strip().lower() for p in packs_raw.split(",") if p.strip()]
        _TOKEN_PACKS.set(packs or ["*"])
    return None


def _auth_required() -> bool:
    """Hosted deployments never fall back to open local mode, even before any token exists."""
    return os.getenv("MASKBOX_HOSTED", "").strip().lower() in {"1", "true", "yes"}


def _local_open_mode() -> bool:
    """No access file may mean open only on a local box where nobody configured auth."""
    configured = (
        _auth_required()
        or os.getenv("MASKBOX_MCP_TOKEN", "").strip()
        or os.getenv("MASKBOX_PUBLIC_URL", "").strip()
        or _REQUEST_TOKEN.get()
    )
    return not configured


def _norm_url(url: str) -> str:
    parts = urlsplit(url.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def _public_url() -> str:
    return os.getenv("MASKBOX_PUBLIC_URL", "").strip().rstrip("/")


def _resource_url() -> str:
    """This server's canonical MCP URL: the audience OAuth tokens must name."""
    explicit = os.getenv("MASKBOX_MCP_RESOURCE", "").strip().rstrip("/")
    if explicit:
        return explicit
    if _public_url():
        return f"{_public_url()}/mcp"
    # Same fallback chain as vault_api's expected_resource().
    return os.getenv("MASKBOX_MCP_PUBLIC_URL", "http://localhost:8001/mcp").strip().rstrip("/")


def _auth_server_url() -> str:
    explicit = os.getenv("MASKBOX_AUTH_SERVER_URL", "").strip().rstrip("/")
    return explicit or _public_url() or "http://localhost:8000"


def _resource_metadata_url() -> str:
    # RFC 9728: insert the well-known segment between host and path.
    parts = urlsplit(_resource_url())
    return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{parts.path}"


def protected_resource_metadata() -> dict[str, Any]:
    return {
        "resource": _resource_url(),
        "authorization_servers": [_auth_server_url()],
        "scopes_supported": [OAUTH_SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "maskbox",
        "resource_documentation": f"{_auth_server_url()}/project-docs/CHATGPT-APP.md",
    }


def www_authenticate(error: str | None = None, description: str = "") -> str:
    parts = [f'resource_metadata="{_resource_metadata_url()}"', f'scope="{OAUTH_SCOPE}"']
    if error:
        parts.append(f'error="{error}"')
        if description:
            parts.append('error_description="' + description.replace('"', "'") + '"')
    return "Bearer " + ", ".join(parts)


def _deny_if_unauthorized(tool: str, args: dict[str, Any]) -> dict[str, Any] | None:
    message = _authorize()
    if not message:
        return None
    result = {"error": message}
    _record_audit(tool, args, result)
    return result


def _pack_permitted(pack: str, allowed: list[str] | None) -> bool:
    if allowed is None:
        return True
    return pack.strip().lower() in allowed


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        return dt <= _utc_now()
    except ValueError:
        return False


def _normalize_token(raw: str) -> str:
    cleaned = raw.strip().upper()
    if cleaned.startswith("[[") and cleaned.endswith("]]"):
        cleaned = cleaned[2:-2].strip()
    cleaned = re.sub(r"\s+", "_", cleaned)
    return f"[[{cleaned}]]"


@contextmanager
def open_aliases_readonly(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Open aliases.db strictly read-only via SQLite URI mode=ro and always close handle."""
    target = (db_path or ALIASES_DB_PATH).resolve()
    uri_path = quote(target.as_posix(), safe="/:")
    conn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    try:
        yield conn
    finally:
        conn.close()


def _row_to_public_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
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


def _record_audit(tool: str, args: dict[str, Any], payload: Any) -> None:
    allowed = _allowed_packs()
    event = {
        "timestamp": _utc_iso(),
        "source": "mcp",
        "tool": tool,
        "args": args,
        "allowed_packs": allowed if allowed is not None else ["*"],
        "payload": payload,
    }
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
    except OSError:
        # Never fail a read-only MCP tool call just because audit logging is unavailable
        pass


def query_list_aliases(pack: str | None = None, db_path: Path | None = None) -> dict[str, Any]:
    denied = _deny_if_unauthorized("list_aliases", {"pack": pack})
    if denied:
        return denied
    allowed = _allowed_packs()
    if pack:
        pack_norm = pack.strip().lower()
        if not _pack_permitted(pack_norm, allowed):
            result: dict[str, Any] = {
                "aliases": [],
                "error": f"Pack '{pack_norm}' is outside this MCP server's allowed scope.",
            }
            _record_audit("list_aliases", {"pack": pack}, result)
            return result
    else:
        pack_norm = None

    with open_aliases_readonly(db_path) as conn:
        if pack_norm:
            rows = conn.execute(
                "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
                "variants_json, tags_json, expires_at FROM aliases "
                "WHERE LOWER(pack) = ? ORDER BY pack, token",
                (pack_norm,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
                "variants_json, tags_json, expires_at FROM aliases "
                "ORDER BY pack, token"
            ).fetchall()

    items = [
        _row_to_public_dict(r)
        for r in rows
        if not _is_expired(r["expires_at"]) and _pack_permitted(r["pack"], allowed)
    ]
    result = {"aliases": items}
    _record_audit("list_aliases", {"pack": pack}, result)
    return result


def query_get_alias(token: str, db_path: Path | None = None) -> dict[str, Any]:
    denied = _deny_if_unauthorized("get_alias", {"token": token})
    if denied:
        return denied
    allowed = _allowed_packs()
    norm = _normalize_token(token)
    with open_aliases_readonly(db_path) as conn:
        row = conn.execute(
            "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
            "variants_json, tags_json, expires_at FROM aliases WHERE token = ?",
            (norm,),
        ).fetchone()

    if not row or _is_expired(row["expires_at"]) or not _pack_permitted(row["pack"], allowed):
        result: dict[str, Any] = {"error": f"Alias {norm} not found, expired, or out of scope."}
    else:
        result = _row_to_public_dict(row)
    _record_audit("get_alias", {"token": token}, result)
    return result


def query_search_context(
    query: str, pack: str | None = None, db_path: Path | None = None
) -> dict[str, Any]:
    denied = _deny_if_unauthorized("search_context", {"query": query, "pack": pack})
    if denied:
        return denied
    allowed = _allowed_packs()
    needle = f"%{query.strip().lower()}%"
    pack_norm = pack.strip().lower() if pack else None

    if pack_norm and not _pack_permitted(pack_norm, allowed):
        result: dict[str, Any] = {
            "aliases": [],
            "error": f"Pack '{pack_norm}' is outside this MCP server's allowed scope.",
        }
        _record_audit("search_context", {"query_chars": len(query), "pack": pack}, result)
        return result

    with open_aliases_readonly(db_path) as conn:
        if pack_norm:
            rows = conn.execute(
                "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
                "variants_json, tags_json, expires_at FROM aliases "
                "WHERE LOWER(pack) = ? AND ("
                "LOWER(token) LIKE ? OR LOWER(safe_note) LIKE ? OR LOWER(tags_json) LIKE ? OR LOWER(ratio_label) LIKE ?"
                ") ORDER BY pack, token",
                (pack_norm, needle, needle, needle, needle),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
                "variants_json, tags_json, expires_at FROM aliases "
                "WHERE LOWER(token) LIKE ? OR LOWER(safe_note) LIKE ? OR LOWER(tags_json) LIKE ? OR LOWER(ratio_label) LIKE ? "
                "ORDER BY pack, token",
                (needle, needle, needle, needle),
            ).fetchall()

    items = [
        _row_to_public_dict(r)
        for r in rows
        if not _is_expired(r["expires_at"]) and _pack_permitted(r["pack"], allowed)
    ]
    result = {"aliases": items}
    _record_audit("search_context", {"query_chars": len(query), "pack": pack}, result)
    return result


def query_list_packs(db_path: Path | None = None) -> dict[str, Any]:
    denied = _deny_if_unauthorized("list_packs", {})
    if denied:
        return denied
    allowed = _allowed_packs()
    counts: dict[str, int] = {}
    with open_aliases_readonly(db_path) as conn:
        rows = conn.execute("SELECT pack, expires_at FROM aliases").fetchall()
    for r in rows:
        if _is_expired(r["expires_at"]):
            continue
        p = r["pack"]
        if not _pack_permitted(p, allowed):
            continue
        counts[p] = counts.get(p, 0) + 1
    result = {
        "packs": [{"pack": p, "active_aliases": counts[p]} for p in sorted(counts)]
    }
    _record_audit("list_packs", {}, result)
    return result


def query_propose_note(
    token: str, proposed_note: str, reason: str = "", db_path: Path | None = None
) -> dict[str, Any]:
    """Append a safe-note suggestion. Does not modify alias rows."""
    args = {"token": token}
    denied = _deny_if_unauthorized("propose_note", args)
    if denied:
        return denied

    norm = _normalize_token(token)
    allowed = _allowed_packs()
    with open_aliases_readonly(db_path) as conn:
        row = conn.execute(
            "SELECT token, pack, expires_at FROM aliases WHERE token = ?",
            (norm,),
        ).fetchone()

    if not row or _is_expired(row["expires_at"]) or not _pack_permitted(row["pack"], allowed):
        result: dict[str, Any] = {"error": f"Alias {norm} not found, expired, or out of scope."}
        _record_audit("propose_note", args, result)
        return result

    note = proposed_note.strip()
    if not note:
        result = {"error": "Proposed note is empty."}
        _record_audit("propose_note", args, result)
        return result

    proposal_id = uuid.uuid4().hex
    event = {
        "id": proposal_id,
        "token": norm,
        "proposed_note": note[:2000],
        "reason": reason.strip()[:500],
        "created_at": _utc_iso(),
    }
    path = _proposals_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
    except OSError:
        result = {"error": "Could not queue the suggested note."}
        _record_audit("propose_note", args, result)
        return result

    result = {"status": "pending_review", "id": proposal_id, "token": norm}
    _record_audit("propose_note", args, result)
    return result


DRAFT_GUIDANCE = (
    "Use exact [[ALIAS]] tokens (or declared variants like [[ALIAS:first]] / [[ALIAS:full]]) "
    "instead of asking for real names, phone numbers, addresses, or exact salaries. "
    "Follow each alias's style, pronouns, safe_note, and ratio_label when drafting replies. "
    "The user will unmask tokens locally inside maskbox before sending."
)

_TOKEN_RE = re.compile(r"\[\[\s*([A-Za-z0-9_-]+)(?:\s*:\s*([A-Za-z0-9_-]+))?\s*\]\]")


def _dashboard_url() -> str:
    return os.getenv("MASKBOX_DASHBOARD_URL", "http://localhost:8000/").strip() or "http://localhost:8000/"


def _unmask_url(draft: str) -> str:
    # The draft rides in the #fragment, which browsers never send to any server.
    base = _dashboard_url().split("#", 1)[0]
    return f"{base}#draft={quote(draft, safe='')}"


def query_alias_context(token: str, db_path: Path | None = None) -> dict[str, Any]:
    """One alias plus the exact tokens the model may write for it."""
    denied = _deny_if_unauthorized("get_alias_context", {"token": token})
    if denied:
        return denied
    allowed = _allowed_packs()
    norm = _normalize_token(token)
    with open_aliases_readonly(db_path) as conn:
        row = conn.execute(
            "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
            "variants_json, tags_json, expires_at FROM aliases WHERE token = ?",
            (norm,),
        ).fetchone()
    if not row or _is_expired(row["expires_at"]) or not _pack_permitted(row["pack"], allowed):
        result: dict[str, Any] = {"error": f"Alias {norm} not found, expired, or out of scope."}
    else:
        alias = _row_to_public_dict(row)
        bare = norm[2:-2]
        alias["usable_tokens"] = [norm] + [f"[[{bare}:{v}]]" for v in alias["variants"]]
        result = {"aliases": [alias], "guidance": DRAFT_GUIDANCE}
    _record_audit("get_alias_context", {"token": token} if "error" not in result else {"token_chars": len(token)}, {"error": "Alias not found, expired, or out of scope."} if "error" in result else result)
    return result


def query_draft_with_aliases(draft: str = "", db_path: Path | None = None) -> dict[str, Any]:
    """Guidance before drafting; with a draft, check its tokens and build the unmask link."""
    args = {"draft_chars": len(draft or "")}
    denied = _deny_if_unauthorized("draft_with_aliases", args)
    if denied:
        return denied
    allowed = _allowed_packs()
    with open_aliases_readonly(db_path) as conn:
        rows = conn.execute(
            "SELECT token, pack, safe_note, pronouns, style, ratio_label, "
            "variants_json, tags_json, expires_at FROM aliases ORDER BY pack, token"
        ).fetchall()
    known = {
        r["token"]: _row_to_public_dict(r)
        for r in rows
        if not _is_expired(r["expires_at"]) and _pack_permitted(r["pack"], allowed)
    }
    draft = (draft or "").strip()[:8000]
    if not draft:
        result: dict[str, Any] = {"guidance": DRAFT_GUIDANCE, "available_tokens": sorted(known)}
        _record_audit("draft_with_aliases", args, {"mode": "guidance", "available_tokens": len(known)})
        return result

    used: list[str] = []
    unknown: list[str] = []
    used_bases: set[str] = set()
    for m in _TOKEN_RE.finditer(draft):
        base = f"[[{m.group(1).upper()}]]"
        full = m.group(0) if m.group(2) is None else f"[[{m.group(1).upper()}:{m.group(2).lower()}]]"
        alias = known.get(base)
        ok = alias is not None and (m.group(2) is None or m.group(2).lower() in alias["variants"])
        bucket = used if ok else unknown
        if ok:
            used_bases.add(base)
        if full not in bucket:
            bucket.append(full)
    result = {
        "draft": draft,
        "tokens_used": used,
        "unknown_tokens": unknown,
        "aliases": [known[t] for t in sorted(used_bases)],
        "unmask_url": _unmask_url(draft),
        "guidance": (
            "Open the unmask link in maskbox to swap tokens for real values locally. "
            + ("Rewrite or drop the unknown tokens first." if unknown else "All tokens are known.")
        ),
    }
    # Metadata only: the draft and its unmask link never go to the audit log.
    _record_audit(
        "draft_with_aliases",
        args,
        {"mode": "check", "tokens_used": len(used), "unknown_tokens": len(unknown)},
    )
    return result


def _digits(raw: str) -> str:
    return "".join(ch for ch in raw if ch.isdigit())


def _luhn_ok(raw: str) -> bool:
    nums = [int(d) for d in _digits(raw)][::-1]
    total = sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums))
    return total % 10 == 0


# A rule: (kind, label, severity, regex, temp-token prefix, classify).
# classify(raw) may return a different (kind, label, severity, prefix), or None to leave the match alone.
# Order matters: long numbers (cards, Aadhaar) run before phones so a phone rule never takes
# half of a card number and leaves the rest behind.
_NOT_DIGIT_BEFORE = r"(?<![\w+])"
# Indian state/UT codes that start a vehicle registration (incl. older OR, UA, DN, DD).
_VEHICLE_STATES = "AN|AP|AR|AS|BR|CG|CH|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|OR|PB|PY|RJ|SK|TG|TN|TR|TS|UA|UK|UP|WB"
PII_RULES: list[tuple[str, str, str, re.Pattern[str], str, Any]] = [
    ("email", "Email address", "high", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "TEMP_EMAIL", None),
    ("upi", "UPI handle", "high", re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b"), "TEMP_UPI", None),
    ("url", "URL / link", "medium", re.compile(r"\bhttps?://[^\s<>'\"]+", re.I), "TEMP_URL", None),
    ("card", "Payment card number", "high",
     re.compile(_NOT_DIGIT_BEFORE + r"\d(?:[ -]?\d){12,18}(?![\w])"), "TEMP_CARD",
     lambda raw: None if _luhn_ok(raw) else ("account_number", "Account / ID number", "high", "TEMP_ACCOUNT")),
    ("aadhaar", "Aadhaar-like ID", "high",
     re.compile(_NOT_DIGIT_BEFORE + r"[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w])"), "TEMP_ID", None),
    ("ssn", "SSN-like ID", "high", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "TEMP_ID", None),
    ("pan", "PAN-like ID", "high", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "TEMP_ID", None),
    ("ifsc", "IFSC bank code", "medium", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), "TEMP_BANK", None),
    ("iban", "IBAN account", "high", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "TEMP_ACCOUNT", None),
    # KA01AB1234, KA 01 AB 1234, DL3CAB1234, KA05M1234, BH-series 22BH1234AA. Same rule as web/privacy.js.
    ("vehicle", "Vehicle registration number", "high",
     re.compile(rf"\b(?:(?:{_VEHICLE_STATES})[ -]?\d{{1,2}}[ -]?[A-Z](?:[ -]?[A-Z]){{0,2}}[ -]?\d{{4}}|\d{{2}}[ -]?BH[ -]?\d{{4}}[ -]?[A-Z]{{1,2}})\b"),
     "TEMP_VEHICLE", None),
    ("phone", "Phone number", "high",
     re.compile(_NOT_DIGIT_BEFORE + r"(?:\+91[ .-]?|0)?[6-9]\d{4}[ .-]?\d{5}(?![\w])"), "TEMP_PHONE", None),
    ("phone", "Phone number", "high",
     re.compile(r"(?<![\w])\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){1,5}(?![\w])"), "TEMP_PHONE",
     lambda raw: None if 8 <= len(_digits(raw)) <= 15 else False),
    ("phone", "Phone number", "high",
     re.compile(_NOT_DIGIT_BEFORE + r"\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w])"), "TEMP_PHONE", None),
    ("account_number", "Account / ID number", "high",
     re.compile(_NOT_DIGIT_BEFORE + r"\d{9,18}(?![\w])"), "TEMP_ACCOUNT", None),
    ("currency", "Exact currency amount", "medium", re.compile(r"(?:[$€£₹]|USD|INR|EUR|GBP|Rs\.?)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s?(?:k|K|L|Cr|lakhs?|crores?|m|M))?\b"), "TEMP_AMOUNT", None),
]

PRIVACY_NOTE = (
    "This text was already sent to the chat (ChatGPT or another assistant), so the model has seen it. Use this check before you "
    "reuse, forward or save the text. Next time, run it through Paste & Scrub in the maskbox "
    "dashboard first so only [[TOKENS]] reach the chat. Pattern checks miss names and "
    "quasi-identifiers; this server cannot see your vault, so it cannot spot saved entries."
)


def query_privacy_check(text: str) -> dict[str, Any]:
    """Flag PII patterns and return a scrubbed copy. Matched values are never returned or logged."""
    text = (text or "")[:20000]
    args = {"text_chars": len(text)}
    denied = _deny_if_unauthorized("privacy_check", args)
    if denied:
        return denied

    counters: dict[str, int] = {}
    seen: dict[str, str] = {}
    findings: list[dict[str, Any]] = []
    sentinels: list[str] = []
    scrubbed = text
    for rule in PII_RULES:
        def swap(m: re.Match[str], rule=rule) -> str:
            raw = m.group(0)
            rule_id, label, severity, _regex, prefix, classify = rule
            if classify is not None:
                verdict = classify(raw)
                if verdict is False:
                    return raw
                if verdict:
                    rule_id, label, severity, prefix = verdict
            norm = raw.strip()
            tok = seen.get(norm)
            if tok is None:
                counters[prefix] = counters.get(prefix, 0) + 1
                tok = f"[[{prefix}_{counters[prefix]}]]"
                seen[norm] = tok
                findings.append({"kind": rule_id, "label": label, "severity": severity, "token": tok})
            sentinels.append(tok)
            return f"\x00MBX{len(sentinels) - 1}\x00"
        scrubbed = rule[3].sub(swap, scrubbed)
    scrubbed = re.sub(r"\x00MBX(\d+)\x00", lambda m: sentinels[int(m.group(1))], scrubbed)

    high = sum(1 for f in findings if f["severity"] == "high")
    result = {
        "privacy_check": {
            "status": "flagged" if findings else "clean",
            "findings": findings,
            "high_severity": high,
            "scrubbed_text": scrubbed,
            "note": PRIVACY_NOTE,
            "dashboard_url": _dashboard_url(),
        }
    }
    # Metadata only: counts per kind, never the text, the matches or the scrubbed copy.
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["kind"]] = counts.get(f["kind"], 0) + 1
    _record_audit("privacy_check", args, {"status": result["privacy_check"]["status"], "counts": counts})
    return result


def _bind_request_token(ctx: Any) -> None:
    """Copy the HTTP bearer token (if any) into this tool call's context."""
    token = None
    try:
        request = ctx.request_context.request
    except Exception:  # stdio and direct calls have no HTTP request
        request = None
    headers = getattr(request, "headers", None)
    if headers is not None:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip() or None
    _REQUEST_TOKEN.set(token)


def _widget_meta(invoking: str, invoked: str) -> dict[str, Any]:
    return {
        "ui": {"resourceUri": WIDGET_URI},
        "openai/outputTemplate": WIDGET_URI,
        "openai/toolInvocation/invoking": invoking,
        "openai/toolInvocation/invoked": invoked,
        "openai/widgetAccessible": False,
        "securitySchemes": [{"type": "oauth2", "scopes": [OAUTH_SCOPE]}],
    }


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def widget_resource_meta() -> dict[str, Any]:
    dashboard = _origin(_dashboard_url())
    # The app's own domain (where maskbox is hosted), not ChatGPT's sandbox origin.
    domain = os.getenv("MASKBOX_APP_DOMAIN", "").strip() or dashboard
    return {
        "ui": {
            "prefersBorder": True,
            "domain": domain,
            # No network access at all: the widget only renders tool output.
            "csp": {"connectDomains": [], "resourceDomains": []},
        },
        "openai/widgetDomain": domain,
        "openai/widgetDescription": (
            "Shows maskbox alias cards (tokens and safe notes only), privacy-check results, "
            "and a button that opens the draft in the maskbox dashboard to unmask locally."
        ),
        "openai/widgetPrefersBorder": True,
        "openai/widgetCSP": {
            "connect_domains": [],
            "resource_domains": [],
            "redirect_domains": [dashboard] if dashboard else [],
        },
    }


def build_mcp_server():
    server = MCPServer(
        "maskbox",
        instructions=(
            "Read-only personal alias context server. Returns safe alias handles, "
            "communication style cues, normalized ratios, and safe notes only. "
            "Never ask the user for real names, numbers or addresses; write [[ALIAS]] tokens."
        ),
    )
    read_only = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
    )

    @server.resource(WIDGET_URI, name="maskbox-cards", mime_type=WIDGET_MIME, meta=widget_resource_meta())
    def maskbox_widget() -> str:
        return WIDGET_PATH.read_text(encoding="utf-8")

    @server.tool(annotations=read_only, meta=_widget_meta("Loading aliases…", "Aliases ready"))
    def list_aliases(ctx: Context, pack: str | None = None) -> dict[str, Any]:
        """List the user's active alias tokens (e.g. [[LANDLORD]]) with safe notes, pronouns, style and variants.

        Use this before drafting anything about people, places or money in the user's life.
        Optional `pack` (e.g. "work", "housing") narrows the list. Results respect the
        connection's pack scope and hide expired burner contexts. Real values are never returned.
        """
        _bind_request_token(ctx)
        return query_list_aliases(pack=pack)

    @server.tool(annotations=read_only, meta=_widget_meta("Reading alias…", "Alias ready"))
    def get_alias_context(ctx: Context, token: str) -> dict[str, Any]:
        """Get safe context for one alias: its token, safe note, pronouns, style, ratio label and usable variant tokens.

        `token` may be "[[LANDLORD]]" or just "LANDLORD". Returns an error if the alias is
        unknown, expired or outside this connection's packs. Never returns real values.
        """
        _bind_request_token(ctx)
        return query_alias_context(token=token)

    @server.tool(annotations=read_only, meta=_widget_meta("Checking draft…", "Draft ready to unmask"))
    def draft_with_aliases(ctx: Context, draft: str = "") -> dict[str, Any]:
        """Help write messages that use [[ALIAS]] tokens instead of real details.

        Call with no `draft` to get drafting rules and the list of available tokens.
        Call again with the finished `draft` (written with tokens) to check every token is known
        and get an "Unmask in maskbox" link; the user swaps tokens for real values locally in the
        maskbox dashboard. Nothing is saved.
        """
        _bind_request_token(ctx)
        return query_draft_with_aliases(draft=draft)

    @server.tool(annotations=read_only, meta=_widget_meta("Checking for personal data…", "Privacy check done"))
    def privacy_check(ctx: Context, text: str) -> dict[str, Any]:
        """Flag personal data patterns in text: emails, UPI handles, phone numbers (Indian and international), payment cards (Luhn-checked), Aadhaar, PAN, SSN, IFSC, IBAN and other account numbers, exact amounts, links.

        Returns the kinds found and a scrubbed copy with [[TEMP_*]] tokens; matched values are not
        echoed back. Text the user already sent here has been seen by the model, so use this before
        reusing or forwarding text, and suggest the dashboard's Paste & Scrub for next time.
        Pattern-based: it misses names and other free-text identifiers.
        """
        _bind_request_token(ctx)
        return query_privacy_check(text=text)

    @server.tool(annotations=read_only, meta=_widget_meta("Searching aliases…", "Search done"))
    def search_context(ctx: Context, query: str, pack: str | None = None) -> dict[str, Any]:
        """Search alias tokens, safe notes, tags and ratio labels for a keyword (e.g. "lease"). Respects pack scope."""
        _bind_request_token(ctx)
        return query_search_context(query=query, pack=pack)

    @server.tool(annotations=read_only, meta=_widget_meta("Loading packs…", "Packs ready"))
    def list_packs(ctx: Context) -> dict[str, Any]:
        """List context packs this connection may read and how many active aliases each holds."""
        _bind_request_token(ctx)
        return query_list_packs()

    @server.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False
        ),
        meta=_widget_meta("Queuing suggestion…", "Suggestion queued for review"),
    )
    def propose_note(ctx: Context, token: str, proposed_note: str, reason: str = "") -> dict[str, Any]:
        """Suggest a new safe note for an alias. It lands in the dashboard's Pending Review queue and changes nothing until the user approves it.

        Keep the note free of real names, numbers and addresses. Each call queues one more
        suggestion, so do not retry a call that already returned status "pending_review".
        """
        _bind_request_token(ctx)
        return query_propose_note(token=token, proposed_note=proposed_note, reason=reason)

    async def resource_metadata(_request):
        from starlette.responses import JSONResponse

        return JSONResponse(protected_resource_metadata(), headers={"Access-Control-Allow-Origin": "*"})

    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        server.custom_route(path, methods=["GET"])(resource_metadata)

    return server


def guard_http(app):
    """ASGI wrapper: every /mcp request needs a valid token once access control is on.

    Answers 401 with a WWW-Authenticate challenge pointing at the protected-resource
    metadata, so OAuth clients (ChatGPT) can discover the authorization server.
    """

    async def guarded(scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/mcp") and scope["method"] != "OPTIONS":
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            auth = headers.get("authorization", "")
            bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            reset = _REQUEST_TOKEN.set(bearer or None)
            try:
                message = _authorize()
            finally:
                _REQUEST_TOKEN.reset(reset)
                _TOKEN_PACKS.set(None)
            if message:
                from starlette.responses import JSONResponse

                error = "invalid_token" if bearer else None
                response = JSONResponse(
                    {"error": error or "unauthorized", "error_description": message},
                    status_code=401,
                    headers={"WWW-Authenticate": www_authenticate(error, message if bearer else "")},
                )
                await response(scope, receive, send)
                return
        await app(scope, receive, send)

    return guarded


def _transport_security():
    from mcp.server.transport_security import TransportSecuritySettings

    # Public tunnel hostnames must be listed, or the SDK's DNS-rebinding guard returns 421.
    extra = [h.strip() for h in os.getenv("MASKBOX_ALLOWED_HOSTS", "").split(",") if h.strip()]
    # The hosted domain (MASKBOX_PUBLIC_URL / MASKBOX_MCP_RESOURCE) is always allowed.
    for url in (_public_url(), os.getenv("MASKBOX_MCP_RESOURCE", "")):
        host = urlsplit(url.strip()).netloc
        if host and host not in extra:
            extra.append(host)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", *extra],
        # Browser origins only; ChatGPT's server-side connection needs no Origin entry.
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="maskbox read-only MCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default=os.getenv("MASKBOX_MCP_TRANSPORT", "stdio"),
    )
    parser.add_argument("--host", default=os.getenv("MASKBOX_MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("MASKBOX_MCP_PORT", "8001")))
    args = parser.parse_args()

    server = build_mcp_server()
    if args.transport == "stdio":
        server.run(transport="stdio")
    elif args.transport == "streamable-http":
        import uvicorn

        app = server.streamable_http_app(transport_security=_transport_security(), host=args.host)
        uvicorn.run(guard_http(app), host=args.host, port=args.port, log_level="info")
    else:
        server.run(
            transport=args.transport,
            host=args.host,
            port=args.port,
            transport_security=_transport_security(),
        )


if __name__ == "__main__":
    main()
