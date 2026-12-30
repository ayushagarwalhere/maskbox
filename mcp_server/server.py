"""maskbox strictly isolated read-only MCP server.

Hard isolation guarantees:
- Opens ONLY aliases.db in SQLite read-only mode (?mode=ro).
- Contains zero crypto logic and zero imports from the dashboard backend.
- Filters out expired TTL contexts on every query.
- Supports pack-level scoping via MASKBOX_ALLOWED_PACKS (comma-separated or "*").
- Logs every MCP request and returned payload to MASKBOX_AUDIT_LOG (JSONL)
  so the web dashboard can display "What the AI Saw".
"""

from __future__ import annotations

import argparse
import contextvars
import hashlib
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("MASKBOX_DATA_DIR", str(BASE_DIR / "data")))
ALIASES_DB_PATH = Path(os.getenv("MASKBOX_ALIASES_DB", str(DATA_DIR / "aliases.db")))
AUDIT_LOG_PATH = Path(os.getenv("MASKBOX_AUDIT_LOG", str(DATA_DIR / "mcp_audit.jsonl")))
ACCESS_FILE_PATH = Path(os.getenv("MASKBOX_ACCESS_FILE", str(DATA_DIR / "mcp_access.json")))

# Set for the duration of one tool call when a bearer token narrows pack scope.
_TOKEN_PACKS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "maskbox_token_packs", default=None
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


def _load_access_manifest() -> dict[str, Any] | None:
    path = ACCESS_FILE_PATH
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def _authorize() -> str | None:
    """Return an error string when this process must not read aliases.

    No access file means local open mode (env pack filter only). Once tokens
    exist, every call must present MASKBOX_MCP_TOKEN. Panic sets locked=true
    and marks those hashes revoked; the file is re-read on every call.
    """
    _TOKEN_PACKS.set(None)
    manifest = _load_access_manifest()
    if manifest is None:
        return None

    locked = bool(manifest.get("locked"))
    tokens = manifest.get("tokens") if isinstance(manifest.get("tokens"), list) else []
    active = [t for t in tokens if isinstance(t, dict) and not t.get("revoked")]
    presented = os.getenv("MASKBOX_MCP_TOKEN", "").strip()

    if not presented:
        if locked or active:
            return (
                "MCP access requires MASKBOX_MCP_TOKEN. "
                "Issue a token in the dashboard and put it in the client env."
            )
        return None

    digest = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    match = next(
        (t for t in tokens if isinstance(t, dict) and t.get("token_hash") == digest),
        None,
    )
    if locked or not match or match.get("revoked"):
        return "MCP token is unknown or revoked. Issue a new token in the dashboard."

    packs_raw = str(match.get("allowed_packs") or "*").strip()
    if not packs_raw or packs_raw == "*":
        _TOKEN_PACKS.set(["*"])
    else:
        packs = [p.strip().lower() for p in packs_raw.split(",") if p.strip()]
        _TOKEN_PACKS.set(packs or ["*"])
    return None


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
        _record_audit("search_context", {"query": query, "pack": pack}, result)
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
    _record_audit("search_context", {"query": query, "pack": pack}, result)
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
    denied = _deny_if_unauthorized("propose_safe_note", args)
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
        _record_audit("propose_safe_note", args, result)
        return result

    note = proposed_note.strip()
    if not note:
        result = {"error": "Proposed note is empty."}
        _record_audit("propose_safe_note", args, result)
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
        _record_audit("propose_safe_note", args, result)
        return result

    result = {"status": "pending_review", "id": proposal_id, "token": norm}
    _record_audit("propose_safe_note", args, result)
    return result


def query_instructions() -> dict[str, Any]:
    denied = _deny_if_unauthorized("get_instructions", {})
    if denied:
        return denied
    result = {
        "instructions": (
            "Use exact [[ALIAS]] tokens (or declared variants like [[ALIAS:first]] / [[ALIAS:full]]) "
            "instead of asking for real names, phone numbers, addresses, or exact salaries. "
            "Follow each alias's style, pronouns, safe_note, and ratio_label when drafting replies. "
            "The user will unmask tokens locally inside maskbox before sending."
        )
    }
    _record_audit("get_instructions", {}, result)
    return result


def build_mcp_server():
    from mcp.server.fastmcp import FastMCP

    server = FastMCP(
        "maskbox",
        instructions=(
            "Read-only personal alias context server. Returns safe alias handles, "
            "communication style cues, normalized ratios, and safe notes only."
        ),
    )

    @server.tool()
    def list_aliases(pack: str | None = None) -> dict[str, Any]:
        """List active AI-safe alias handles and safe context notes, optionally filtered by pack."""
        return query_list_aliases(pack=pack)

    @server.tool()
    def get_alias(token: str) -> dict[str, Any]:
        """Fetch safe context metadata for one alias handle (e.g. '[[LANDLORD]]' or 'LANDLORD')."""
        return query_get_alias(token=token)

    @server.tool()
    def search_context(query: str, pack: str | None = None) -> dict[str, Any]:
        """Search safe alias notes, handles, tags, and ratio labels."""
        return query_search_context(query=query, pack=pack)

    @server.tool()
    def list_packs() -> dict[str, Any]:
        """List available context packs and their active alias counts."""
        return query_list_packs()

    @server.tool()
    def get_instructions() -> dict[str, Any]:
        """Explain how to write drafts using [[ALIAS]] placeholders for local unmasking."""
        return query_instructions()

    @server.tool()
    def propose_safe_note(token: str, proposed_note: str, reason: str = "") -> dict[str, Any]:
        """Suggest a safe-note update. It stays pending until the user approves it in the dashboard."""
        return query_propose_note(token=token, proposed_note=proposed_note, reason=reason)

    return server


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
    else:
        server.settings.host = args.host
        server.settings.port = args.port
        server.run(transport=args.transport)


if __name__ == "__main__":
    main()
