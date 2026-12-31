"""Runs the JavaScript PII pattern harness (tests/privacy_patterns.mjs) with Node."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).with_name("privacy_patterns.mjs")


def test_browser_pii_patterns() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    result = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr or result.stdout
