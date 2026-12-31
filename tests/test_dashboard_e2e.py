"""Browser test for the web dashboard: onboarding, decoy vault, add alias, scrub,
unmask, #draft handoff, audit view and backup export.

Skips cleanly when Playwright or a Chromium build is not available.
Run: pytest tests/test_dashboard_e2e.py -v
"""

from __future__ import annotations

import glob
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _chromium_path() -> str | None:
    # Prefer an explicit path, then any installed headless shell, else Playwright's default.
    if os.getenv("MASKBOX_CHROMIUM"):
        return os.environ["MASKBOX_CHROMIUM"]
    base = Path(os.getenv("LOCALAPPDATA", "")) / "ms-playwright"
    hits = sorted(glob.glob(str(base / "chromium_headless_shell-*" / "*" / "chrome-headless-shell*.exe")))
    return hits[-1] if hits else None


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data = tmp_path_factory.mktemp("maskbox-data")
    port = int(os.getenv("MASKBOX_E2E_PORT", "0")) or _free_port()
    env = {**os.environ, "MASKBOX_DATA_DIR": str(data)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "vault_api.main:app", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urlopen(url + "/api/health", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.terminate()
        pytest.skip("vault_api did not start")
    yield url
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(executable_path=_chromium_path())
        except Exception as exc:  # no browser installed
            pytest.skip(f"Chromium not available: {exc}")
        yield b
        b.close()


def test_dashboard_end_to_end(server, browser, tmp_path) -> None:
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
    ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=server)
    page = ctx.new_page()
    # Key derivation (600k PBKDF2 rounds) is slow on a busy machine
    page.set_default_timeout(90_000)
    page.set_default_navigation_timeout(90_000)
    errors: list[str] = []
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.on("pageerror", lambda e: errors.append(str(e)))

    # --- first-run onboarding ---
    page.goto(server + "/", wait_until="domcontentloaded")
    page.locator('.step[data-step="welcome"]').wait_for()
    page.get_by_role("button", name="Set up my vault").click()
    page.get_by_text("Once it's in ChatGPT or Claude, the model saw it").wait_for()
    page.get_by_role("button", name="Got it, continue").click()
    page.fill("#setup-pass", "correct horse battery staple")
    page.fill("#setup-pass-confirm", "correct horse battery staple")
    page.click("#setup-submit-btn")
    key = page.locator("#recovery-key-display")
    key.wait_for()
    assert len(key.inner_text().replace("-", "")) == 20
    assert page.is_disabled("#recovery-done-btn")
    page.check("#recovery-ack")
    page.click("#recovery-done-btn")
    page.locator("#app").wait_for()
    assert "empty" in page.locator("#findings").inner_text().lower() or page.locator("#score-level").inner_text()

    # --- decoy vault replaces the real one only after typed confirmation ---
    page.click('.nav-btn[data-view="security"]')
    page.get_by_role("button", name="Load decoy vault").click()
    page.fill("#confirm-type", "replace")
    page.click("#confirm-ok")
    page.locator("#demo-pill").wait_for()
    page.click('.nav-btn[data-view="overview"]')
    findings = page.locator("#findings").inner_text()
    assert "[[NEIGHBOUR]]" in findings and "single someone out" in findings

    # --- add alias, with the safe-note linter blocking a leaked real value ---
    page.click('.nav-btn[data-view="vault"]')
    page.locator("#view-vault").get_by_role("button", name="Add alias").click()
    page.fill("#f-token", "BOSS")
    page.fill("#f-pack", "work")
    page.fill("#f-full", "Priya Nair")
    page.fill("#f-safe-note", "Ask Priya Nair before Friday")
    assert page.is_disabled("#save-alias-btn")
    page.fill("#f-safe-note", "Likes short weekly updates")
    page.click("#save-alias-btn")
    page.locator(".token-btn", has_text="[[BOSS]]").wait_for()
    assert "Priya Nair" in page.locator("#alias-list").inner_text()

    # --- the alias name is AI-visible: a real name in it must be blocked ---
    page.locator("#view-vault").get_by_role("button", name="Add alias").click()
    page.fill("#f-token", "SUNITA-rao")
    page.fill("#f-full", "Sunita Rao")
    page.fill("#f-safe-note", "Prefers email")
    assert page.is_disabled("#save-alias-btn")
    assert "alias name gives away a real value" in page.locator("#safe-note-lint").inner_text()
    page.fill("#f-token", "NEW_BOSS")
    assert page.is_enabled("#save-alias-btn")
    page.locator("#alias-dialog [data-close]").first.click()
    leaks = page.evaluate(
        """async () => {
          const { tokenLeaks, assessExposure } = await import('/static/exposure.js');
          const vault = [{ token: '[[SUNITA_RAO]]', pack: 'work', safe_note: '', secret: { full: 'Sunita Rao', first: 'Sunita' } }];
          return {
            under: tokenLeaks('[[SUNITA_RAO]]', vault).map(l => l.severity),
            first: tokenLeaks('[[ASK_SUNITA]]', [], { full: 'Sunita Rao', first: 'Sunita' }).map(l => l.severity),
            clean: tokenLeaks('[[PERSON_1]]', vault).length,
            score: assessExposure({ aliases: vault }).findings[0].severity,
          };
        }"""
    )
    assert leaks["under"] and set(leaks["under"]) == {"critical"}  # full value and short form both match
    assert leaks["first"] == ["critical"] and leaks["clean"] == 0 and leaks["score"] == "critical"

    # --- scrub ---
    page.click('.nav-btn[data-view="scrub"]')
    page.locator("#view-scrub").get_by_role("button", name="Sample").click()
    scrubbed = page.locator("#scrub-preview").inner_text()
    assert "[[LANDLORD]]" in scrubbed and "Rajesh Verma" not in scrubbed
    assert "+91 98200" not in scrubbed
    page.click("#copy-scrub-btn")
    # "Make alias" for a visible name suggests a neutral handle, never the name itself
    page.fill("#scrub-input", "Please loop in Sunita Rao on this.")
    page.get_by_role("button", name="Make alias").first.click()
    assert page.input_value("#f-token") == "PERSON_1"
    assert page.input_value("#f-full") == "Sunita Rao"
    page.locator("#alias-dialog [data-close]").first.click()
    page.locator("#view-scrub").get_by_role("button", name="Sample").click()
    page.click("#copy-scrub-btn")
    assert "[[LANDLORD]]" in page.evaluate("navigator.clipboard.readText()")

    # --- unmask with leftover token warning ---
    page.click('.nav-btn[data-view="unmask"]')
    page.locator("#view-unmask").get_by_role("button", name="Sample").click()
    preview = page.locator("#unmask-preview").inner_text()
    assert "Rajesh" in preview and "[[LANDLORD" not in preview
    assert "[[UNKNOWN_LAWYER]]" in page.locator("#unmask-notes").inner_text()

    # --- #draft= handoff, cleared from the URL after reading ---
    page.evaluate("location.hash = 'draft=' + encodeURIComponent('Hi [[MANAGER:first]]')")
    page.wait_for_function("document.getElementById('unmask-preview').innerText.includes('Elena')")
    assert "#" not in page.url

    # --- audit view ---
    page.click('.nav-btn[data-view="audit"]')
    page.locator("#view-audit summary", has_text="Try a lookup yourself").click()
    page.fill("#preview-arg", "[[MANAGER]]")
    page.locator("#preview-form").get_by_role("button", name="Run").click()
    entry = page.locator(".entry", has=page.locator(".entry-saw", has_text="[[MANAGER]]")).first
    entry.wait_for()
    assert "No real values in any response" in page.locator("#audit-verdict").inner_text()
    payload = entry.locator("pre").text_content()
    assert "[[MANAGER]]" in payload and "Elena" not in payload

    # --- backup export ---
    page.click('.nav-btn[data-view="security"]')
    with page.expect_download() as dl:
        page.get_by_role("button", name="Export backup").click()
    saved = tmp_path / dl.value.suggested_filename
    dl.value.save_as(saved)
    text = saved.read_text(encoding="utf-8")
    assert saved.suffix == ".maskbox" and "maskbox-e2ee-v1" in text and "Rajesh" not in text

    # --- passphrase change re-opens a temporary exportable key; the live one is not extractable ---
    assert page.evaluate(
        "import('/static/crypto.js').then(m => m.createVaultHeader('throwaway-pass')).then(h => h.dek.extractable)"
    ) is False
    page.fill("#cur-pass", "demo-maskbox-vault")
    page.fill("#new-pass", "a new long passphrase")
    page.get_by_role("button", name="Change", exact=True).click()
    page.get_by_text("Passphrase changed.").wait_for()

    # --- lock clears the session ---
    page.click("#lock-btn")
    page.locator('.step[data-step="unlock"]').wait_for()
    page.fill("#unlock-pass", "a new long passphrase")
    page.click("#unlock-submit-btn")
    page.locator("#app").wait_for()
    page.click('.nav-btn[data-view="vault"]')
    page.locator(".token-btn", has_text="[[BOSS]]").wait_for()

    assert not errors, errors
    ctx.close()
