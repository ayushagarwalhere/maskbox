"""Dual-SQLite configuration and schema helpers for vault_api.

Physical isolation:
- vault.db   stores ONLY ciphertext, salt, IVs, wrapped DEK, and opaque metadata.
- aliases.db stores ONLY AI-safe handles, packs, style/pronoun cues, linted safe notes,
             TTL expiry timestamps, and proposed note updates pending review.
- mcp_audit.jsonl is written by mcp_server and read read-only by vault_api.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("MASKBOX_DATA_DIR", str(BASE_DIR / "data")))

VAULT_DB_PATH = Path(os.getenv("MASKBOX_VAULT_DB", str(DATA_DIR / "vault.db")))
ALIASES_DB_PATH = Path(os.getenv("MASKBOX_ALIASES_DB", str(DATA_DIR / "aliases.db")))
AUDIT_LOG_PATH = Path(os.getenv("MASKBOX_AUDIT_LOG", str(DATA_DIR / "mcp_audit.jsonl")))
# Token hashes and the panic lock only. The MCP process reads this file and never opens vault.db.
ACCESS_FILE_PATH = Path(os.getenv("MASKBOX_ACCESS_FILE", str(DATA_DIR / "mcp_access.json")))

KDF_EXTRA_COLUMNS = (
    ("kdf_memory_kib", "INTEGER"),
    ("kdf_parallelism", "INTEGER"),
    ("recovery_kdf_algo", "TEXT"),
    ("recovery_kdf_iterations", "INTEGER"),
    ("recovery_kdf_memory_kib", "INTEGER"),
    ("recovery_kdf_parallelism", "INTEGER"),
)


def ensure_parent_dirs() -> None:
    VAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    ALIASES_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    ACCESS_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)


@contextmanager
def connect_vault_db() -> Iterator[sqlite3.Connection]:
    ensure_parent_dirs()
    conn = sqlite3.connect(str(VAULT_DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def connect_aliases_db() -> Iterator[sqlite3.Connection]:
    ensure_parent_dirs()
    conn = sqlite3.connect(str(ALIASES_DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # DELETE journal mode is safest when another container mounts aliases.db :ro
    conn.execute("PRAGMA journal_mode=DELETE;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_databases() -> None:
    """Initialize both physically separate SQLite databases."""
    with connect_vault_db() as vconn:
        vconn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL DEFAULT 1,
                kdf_algo TEXT NOT NULL,
                kdf_iterations INTEGER NOT NULL,
                kdf_salt_b64 TEXT NOT NULL,
                wrapped_dek_b64 TEXT NOT NULL,
                wrapped_dek_iv_b64 TEXT NOT NULL,
                recovery_salt_b64 TEXT,
                recovery_wrapped_dek_b64 TEXT,
                recovery_wrapped_dek_iv_b64 TEXT,
                is_demo INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault_secrets (
                token TEXT PRIMARY KEY,
                ciphertext_b64 TEXT NOT NULL,
                iv_b64 TEXT NOT NULL,
                aad TEXT NOT NULL,
                key_version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mcp_tokens (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                allowed_packs TEXT NOT NULL DEFAULT '*',
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                revoked_at TEXT
            );

            -- OAuth 2.1 (ChatGPT and other MCP clients). Only token hashes are stored.
            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                redirect_uris_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oauth_grants (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                client_name TEXT NOT NULL,
                allowed_packs TEXT NOT NULL,
                resource TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS oauth_tokens (
                token_hash TEXT PRIMARY KEY,
                grant_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant ON oauth_tokens(grant_id);

            -- Hosted-mode owner sessions (hash of the cookie value only).
            CREATE TABLE IF NOT EXISTS owner_sessions (
                session_hash TEXT PRIMARY KEY,
                cred_fp TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        # Argon2id params per wrap. Vaults made before this have them NULL, which means
        # PBKDF2 as kdf_algo/kdf_iterations say, for both the passphrase and recovery wraps.
        have = {r[1] for r in vconn.execute("PRAGMA table_info(vault_meta)")}
        for col, kind in KDF_EXTRA_COLUMNS:
            if col not in have:
                vconn.execute(f"ALTER TABLE vault_meta ADD COLUMN {col} {kind}")

    with connect_aliases_db() as aconn:
        aconn.executescript(
            """
            CREATE TABLE IF NOT EXISTS aliases (
                token TEXT PRIMARY KEY,
                pack TEXT NOT NULL DEFAULT 'general',
                safe_note TEXT NOT NULL DEFAULT '',
                pronouns TEXT NOT NULL DEFAULT '',
                style TEXT NOT NULL DEFAULT 'neutral',
                ratio_label TEXT NOT NULL DEFAULT '',
                variants_json TEXT NOT NULL DEFAULT '[]',
                tags_json TEXT NOT NULL DEFAULT '[]',
                expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_aliases_pack ON aliases(pack);
            CREATE INDEX IF NOT EXISTS idx_aliases_expires ON aliases(expires_at);

            CREATE TABLE IF NOT EXISTS proposed_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT NOT NULL,
                proposed_note TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'mcp',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                reviewed_at TEXT
            );
            """
        )
