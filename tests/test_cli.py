"""The maskbox CLI never passes the vault path to the MCP process."""

from __future__ import annotations

import maskbox_cli


def test_mcp_env_drops_vault_path() -> None:
    env = maskbox_cli.mcp_env({"MASKBOX_VAULT_DB": "/v/vault.db", "MASKBOX_ALIASES_DB": "/a.db"})
    assert env == {"MASKBOX_ALIASES_DB": "/a.db"}


def test_version_command(capsys) -> None:
    assert maskbox_cli.main(["version"]) == 0
    assert capsys.readouterr().out.strip().startswith("0.2.0")
