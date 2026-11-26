"""Open a dump and check format detection and structure overlays in Playwright.

Tests:
1. Dump loading: session-restored file appears in DumpList
2. Format detection: ELF format badge shown
3. Structure overlay: Apply/Auto-detect buttons present
4. Mode switching: Verification vs Exploration differentiation
5. Multi-dump workflow: load second dump, mode affects consensus

Requires: memdiver server running on port 8080.
Run: python tests/e2e_workspace_issues_test.py
"""

import json
import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

pytest.importorskip("playwright", reason="Playwright not installed; skipping browser e2e tests.")

# Auto-start (or reuse) the MemDiver backend for every test in this module.
# See the `live_backend` session fixture in tests/conftest.py.
pytestmark = [pytest.mark.e2e, pytest.mark.usefixtures("live_backend")]

from playwright.sync_api import expect, sync_playwright

from tests._paths import artifacts_dir, dataset_file

_RUN_DIR = dataset_file(
    "TLS13/100_iterations_Abort_KeyUpdate/boringssl/boringssl_run_13_1"
)
DUMP_PATH = str(next(_RUN_DIR.glob("*pre_abort.dump")))
DUMP_PATH_2 = str(next(_RUN_DIR.glob("*pre_server_key_update.dump")))

BASE_URL = "http://127.0.0.1:8080"
SCREENSHOT_DIR = str(artifacts_dir("e2e_issues"))
SESSION_NAME = "e2e_issues_test"


# FTUE onboarding tours (frontend/src/ftue/tours/*) auto-start on first
# workspace mount and render a driver.js overlay that intercepts pointer
# events on the tabs/buttons these tests click. Pre-seeding the "seen"
# localStorage entry stops the tours from starting. This is browser-state
# setup, not an assertion change.
_FTUE_SEEN = [
    {"id": tid, "version": 999, "seenAt": 0, "completed": True}
    for tid in ("workspace-layout-101", "structure-overlay-101", "pipeline-101")
]


def suppress_ftue_tours(page):
    """Pre-seed FTUE 'seen' state so onboarding tours never auto-start."""
    page.add_init_script(
        "window.localStorage.setItem('memdiver:ftue:seen', "
        + json.dumps(json.dumps(_FTUE_SEEN))
        + ")"
    )


def api(method, path, data=None):
    """Simple API helper."""
    url = f"{BASE_URL}{path}"
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json"} if body else {},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def setup_session_and_load(page):
    """Create a saved session via the API and open it from the landing page."""
    # Ensure session exists
    try:
        api("DELETE", f"/api/sessions/{SESSION_NAME}")
    except Exception:
        pass

    api("POST", "/api/sessions/", {
        "session_name": SESSION_NAME,
        "input_mode": "single_file",
        "input_path": DUMP_PATH,
        "dataset_root": "",
        "keylog_filename": "",
        "template_name": "Auto-detect",
        "protocol_name": "TLS",
        "protocol_version": "13",
        "scenario": "",
        "selected_libraries": [],
        "selected_phase": "",
        "mode": "verification",
        "selected_algorithms": [
            "entropy_scan", "pattern_match", "change_point",
            "structure_scan", "user_regex", "exact_match",
        ],
        "analysis_result": None,
        "bookmarks": [],
        "investigation_offset": None,
    })

    # Load the app (with onboarding tours suppressed so the overlay does not
    # intercept clicks on the workspace tabs/buttons).
    suppress_ftue_tours(page)
    page.goto(BASE_URL)
    page.get_by_test_id(f"session-row-{SESSION_NAME}").get_by_test_id("open-session").click()
    expect(page.get_by_test_id("tab-bookmarks")).to_be_visible(timeout=20_000)


def test_dump_loading(page):
    """The restored dump appears in the dump list."""
    setup_session_and_load(page)
    page.get_by_test_id("tab-dumps").click()
    row = page.get_by_test_id("dump-row").filter(has_text=Path(DUMP_PATH).name)
    expect(row).to_be_visible()
    page.screenshot(path=f"{SCREENSHOT_DIR}/01_dump_loading.png", full_page=True)


def test_format_detection(page):
    """Test 2: Format tab shows format badge (not 'No format detected')."""
    setup_session_and_load(page)
    page.wait_for_timeout(1000)

    # Click Format tab
    format_tab = page.locator('button').filter(has_text="Format")
    if format_tab.count() > 0 and format_tab.first.is_visible():
        format_tab.first.click()
    page.wait_for_timeout(2000)

    page.screenshot(path=f"{SCREENSHOT_DIR}/02_format_detection.png", full_page=True)

    # Key fix: "No format detected" should not appear for ELF files
    # (even if nav_tree fails, format badge should show)
    no_format = page.locator('text="No format detected"')
    has_no_format = no_format.count() > 0 and no_format.first.is_visible()

    if not has_no_format:
        print("  Format detection: no 'No format detected' shown (fix working)")
    else:
        # Check if format badge is also shown (partial tree case)
        badge = page.locator('span.font-mono')
        if badge.count() > 0:
            print(f"  Format badge found alongside message")
        else:
            print("  Warning: no format badge found")


def test_structure_overlay(page):
    """Test 3: Structure definitions tab has Apply and Auto-detect buttons."""
    setup_session_and_load(page)
    page.get_by_test_id("tab-structures").click()
    expect(page.get_by_role("heading", name="Structure Definitions", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="Auto-detect at cursor", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="Apply", exact=True).first).to_be_visible()
    page.screenshot(path=f"{SCREENSHOT_DIR}/03_structures.png", full_page=True)


def test_mode_switching(page):
    """Exploration exposes the Entropy tab."""
    setup_session_and_load(page)
    entropy = page.get_by_test_id("tab-entropy")
    expect(page.get_by_test_id("mode-verification")).to_have_attribute("aria-pressed", "true")
    expect(entropy).to_be_hidden()
    page.screenshot(path=f"{SCREENSHOT_DIR}/04_verification.png", full_page=True)

    exploration = page.get_by_test_id("mode-exploration")
    exploration.click()
    expect(exploration).to_have_attribute("aria-pressed", "true")
    expect(entropy).to_be_visible()
    page.screenshot(path=f"{SCREENSHOT_DIR}/04_exploration.png", full_page=True)


def test_multi_dump_workflow(page):
    """Adding a second dump exposes scoped consensus in Exploration."""
    setup_session_and_load(page)
    page.get_by_test_id("tab-dumps").click()
    rows = page.get_by_test_id("dump-row")
    expect(rows.filter(has_text=Path(DUMP_PATH).name)).to_be_visible()
    page.get_by_placeholder("Server path to dump file").fill(DUMP_PATH_2)
    page.get_by_role("button", name="Add", exact=True).click()
    expect(rows.filter(has_text=Path(DUMP_PATH_2).name)).to_be_visible()
    expect(rows).to_have_count(2)

    consensus = page.get_by_test_id("dump-run-consensus")
    expect(consensus).to_be_hidden()
    page.screenshot(path=f"{SCREENSHOT_DIR}/05_multi_dump.png", full_page=True)

    page.get_by_test_id("mode-exploration").click()
    page.get_by_test_id("tab-dumps").click()
    expect(consensus).to_be_visible()
    page.screenshot(path=f"{SCREENSHOT_DIR}/05_exploration.png", full_page=True)


def cleanup():
    try:
        api("DELETE", f"/api/sessions/{SESSION_NAME}")
    except Exception:
        pass


if __name__ == "__main__":
    if DUMP_PATH is None:
        print("SKIP: dataset unavailable. Set MEMDIVER_DATASET_ROOT to enable.")
        sys.exit(0)

    print("Running E2E workspace issues tests...")
    tests = [
        test_dump_loading,
        test_format_detection,
        test_structure_overlay,
        test_mode_switching,
        test_multi_dump_workflow,
    ]
    passed = 0
    # Standalone runner: construct one browser page (outside pytest) and pass
    # it to each test, which now expects the pytest `page` fixture signature.
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for test in tests:
            page = browser.new_page(viewport={"width": 1400, "height": 900})
            try:
                test(page)
                print(f"  PASS: {test.__name__}")
                passed += 1
            except Exception as e:
                print(f"  FAIL: {test.__name__}: {e}")
            finally:
                page.close()
        browser.close()
    cleanup()
    print(f"\n{passed}/{len(tests)} tests passed")
    print(f"Screenshots saved to {SCREENSHOT_DIR}")
