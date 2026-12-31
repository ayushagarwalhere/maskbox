"""Runs the key-derivation harness (tests/kdf_vault.mjs) with Node, using the real Argon2id params."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).with_name("kdf_vault.mjs")


def test_argon2id_and_legacy_pbkdf2_unwrap() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    result = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stderr or result.stdout
