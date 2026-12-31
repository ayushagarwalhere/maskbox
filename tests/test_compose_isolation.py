"""docker-compose.yml must keep the MCP container away from vault.db."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

COMPOSE = Path(__file__).resolve().parent.parent / "docker-compose.yml"


def _services() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]


def _mcp_services() -> dict:
    found = {
        name: svc
        for name, svc in _services().items()
        if "mcp_server" in str((svc.get("build") or {}).get("dockerfile", "")) or name.startswith("mcp")
    }
    assert found, "no MCP service found in docker-compose.yml"
    return found


def _mounts(svc: dict) -> list[tuple[str, str, str]]:
    out = []
    for vol in svc.get("volumes", []):
        if isinstance(vol, dict):
            mode = "ro" if vol.get("read_only") else "rw"
            out.append((str(vol.get("source", "")), str(vol.get("target", "")), mode))
        else:
            parts = vol.split(":")
            out.append((parts[0], parts[1] if len(parts) > 1 else parts[0], parts[2] if len(parts) > 2 else "rw"))
    return out


def test_mcp_container_mounts_aliases_read_only_and_no_vault() -> None:
    for name, svc in _mcp_services().items():
        mounts = _mounts(svc)
        aliases = [m for m in mounts if "aliases" in m[0] or "aliases" in m[1]]
        assert aliases, f"{name}: aliases volume missing"
        assert all(mode == "ro" for _, _, mode in aliases), f"{name}: aliases mount must be :ro"
        for src, target, _ in mounts:
            assert "vault" not in src and "vault" not in target, f"{name}: must not mount {src}:{target}"
        env = svc.get("environment") or {}
        keys = env.keys() if isinstance(env, dict) else [e.split("=", 1)[0] for e in env]
        assert "MASKBOX_VAULT_DB" not in keys, f"{name}: MCP must not know the vault path"


def test_vault_api_owns_the_vault_volume() -> None:
    mounts = _mounts(_services()["vault_api"])
    assert any("vault" in src for src, _, _ in mounts)
