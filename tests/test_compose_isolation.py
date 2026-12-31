"""docker-compose.yml must keep the MCP container away from vault.db."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.yml"
COMPOSE_FILES = [COMPOSE, ROOT / "docker-compose.hosted.yml"]


def _services(path: Path = COMPOSE) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["services"]


def _mcp_services(path: Path = COMPOSE) -> dict:
    found = {
        name: svc
        for name, svc in _services(path).items()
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


@pytest.mark.parametrize("compose", COMPOSE_FILES, ids=lambda p: p.name)
def test_mcp_container_mounts_aliases_read_only_and_no_vault(compose: Path) -> None:
    for name, svc in _mcp_services(compose).items():
        mounts = _mounts(svc)
        aliases = [m for m in mounts if "aliases" in m[0] or "aliases" in m[1]]
        assert aliases, f"{name}: aliases volume missing"
        assert all(mode == "ro" for _, _, mode in aliases), f"{name}: aliases mount must be :ro"
        for src, target, _ in mounts:
            assert "vault" not in src and "vault" not in target, f"{name}: must not mount {src}:{target}"
        env = svc.get("environment") or {}
        keys = env.keys() if isinstance(env, dict) else [e.split("=", 1)[0] for e in env]
        assert "MASKBOX_VAULT_DB" not in keys, f"{name}: MCP must not know the vault path"


@pytest.mark.parametrize("compose", COMPOSE_FILES, ids=lambda p: p.name)
def test_vault_api_owns_the_vault_volume(compose: Path) -> None:
    mounts = _mounts(_services(compose)["vault_api"])
    assert any("vault" in src for src, _, _ in mounts)


def test_hosted_compose_publishes_only_caddy_and_runs_hosted() -> None:
    services = _services(ROOT / "docker-compose.hosted.yml")
    for name, svc in services.items():
        if name != "caddy":
            assert not svc.get("ports"), f"{name}: only Caddy may publish ports in hosted mode"
    for name in ("vault_api", "mcp_server"):
        assert services[name]["environment"]["MASKBOX_HOSTED"] == "1"
    vault_env = services["vault_api"]["environment"]
    assert vault_env["MASKBOX_TRUSTED_IP_HEADER"] == "X-Forwarded-For"
    assert "MASKBOX_OWNER_PASSWORD_HASH" not in services["mcp_server"]["environment"]


def test_fly_start_script_file_modes() -> None:
    """Parse deploy/fly/start.sh: MCP user reads aliases/token hashes, never writes them, never sees the vault."""
    import re

    script = (ROOT / "deploy" / "fly" / "start.sh").read_text(encoding="utf-8")
    modes = {path: mode for mode, paths in re.findall(r"^chmod (\d{4}) (.+)$", script, re.M) for path in paths.split()}
    owners = {path: owner for owner, paths in re.findall(r"^chown -R (\S+) (.+)$", script, re.M) for path in paths.split()}
    assert modes["/data/vault"] == "0700" and owners["/data/vault"] == "vault:maskbox"
    for d in ("/data/aliases", "/data/access"):
        assert owners[d] == "vault:maskbox"
        mode = int(modes[d], 8)
        assert (mode & 0o022) == 0, d  # no group/other write
        assert (mode & 0o050) == 0o050, d  # group can list and enter
    assert "find /data/aliases /data/access -type f -exec chmod 0640" in script
    assert "find /data/vault -type f -exec chmod 0600" in script
    vault_line = next(line for line in script.splitlines() if "--reuid=vault" in line)
    assert "umask 027" in vault_line
    mcp_line = next(line for line in script.splitlines() if "--reuid=mcp" in line)
    assert "umask 007" in mcp_line
    assert "--reuid=web" in script, "Caddy must not run as root"
    assert re.search(r"env -u MASKBOX_VAULT_DB", script)
