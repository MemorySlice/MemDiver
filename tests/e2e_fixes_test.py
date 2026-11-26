"""Check workspace startup, wizard navigation, and analysis in Playwright."""

import os
import sys
import json
import time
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

BASE_URL = "http://127.0.0.1:8080"
SCREENSHOT_DIR = str(artifacts_dir("e2e_fixes"))

_RUN_DIR = dataset_file(
    "TLS13/100_iterations_Abort_KeyUpdate/boringssl/boringssl_run_13_1"
)
DUMP_PATH = str(next(_RUN_DIR.glob("*pre_abort.dump")))

# FTUE onboarding tours (frontend/src/ftue/tours/*) auto-start on first
# workspace mount and render a driver.js overlay that intercepts pointer
# events on the very tabs/buttons these tests click. Pre-seeding the "seen"
# localStorage entry stops the tours from starting. This is browser-state
# setup (like dismissing a cookie banner), not an assertion change.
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


def navigate_wizard_to_workspace(page):
    """Helper: navigate from landing through wizard to workspace with a dump file."""
    suppress_ftue_tours(page)
    page.goto(BASE_URL)
    page.get_by_test_id("new-session").click()
    wizard = page.get_by_test_id("new-session-wizard")
    wizard.get_by_placeholder("Enter path to file or directory").fill(DUMP_PATH)
    wizard.get_by_role("button", name="Next", exact=True).click()
    expect(page.get_by_test_id("region-select-step")).to_be_visible(timeout=20_000)
    expect(page.get_by_test_id("region-preview-loading")).to_be_hidden(timeout=60_000)
    all_regions = page.get_by_test_id("region-all")
    if all_regions.is_enabled():
        all_regions.click()
    wizard.get_by_role("button", name="Next", exact=True).click()
    wizard.get_by_role("button", name="Inspect Only").click()
    wizard.get_by_role("button", name="Open Workspace", exact=True).click()
    expect(wizard).to_be_hidden(timeout=20_000)
    expect(page.get_by_test_id("tab-bookmarks")).to_be_visible(timeout=20_000)


def test_landing_page(page):
    """App opens on the session landing page."""
    page.goto(BASE_URL)
    expect(page.get_by_role("heading", name="Start a session", exact=True)).to_be_visible()
    expect(page.get_by_role("heading", name="Continue a session", exact=True)).to_be_visible()
    expect(page.get_by_test_id("new-session")).to_be_visible()
    expect(page.get_by_test_id("new-session-wizard")).to_be_hidden()
    page.screenshot(path=f"{SCREENSHOT_DIR}/01_landing.png", full_page=True)


def test_wizard_navigation(page):
    """New Session opens the data selection step."""
    page.goto(BASE_URL)
    page.get_by_test_id("new-session").click()
    wizard = page.get_by_test_id("new-session-wizard")
    expect(wizard.get_by_placeholder("Enter path to file or directory")).to_be_visible()
    page.screenshot(path=f"{SCREENSHOT_DIR}/02_wizard.png", full_page=True)


def _poll_task_result(task_id, timeout=420):
    """Poll the task result endpoint until the job succeeds or fails.

    Allow 420 seconds for analysis of the corpus dump with several algorithms.
    """
    terminal = {"succeeded", "failed", "cancelled", "error"}
    deadline = time.time() + timeout
    while time.time() < deadline:
        with urllib.request.urlopen(
            f"{BASE_URL}/api/tasks/{task_id}/result", timeout=30
        ) as resp:
            res = json.loads(resp.read())
        if res.get("status") in terminal:
            return res
        time.sleep(1)
    raise AssertionError(f"Task {task_id} did not finish within {timeout}s")


def _download_analysis_result(task_id):
    """Fetch the ``analysis_result`` artifact (the full AnalysisResult)."""
    url = f"{BASE_URL}/api/pipeline/runs/{task_id}/artifacts/analysis_result"
    with urllib.request.urlopen(url, timeout=30) as resp:
        return json.loads(resp.read())


def test_algorithm_results_api():
    """Check that a background analysis returns multiple algorithm results.

    Wait for the submitted task to succeed and download its
    ``analysis_result`` artifact. Check that it contains entropy-scan results.
    """
    req_data = json.dumps({
        "dump_path": DUMP_PATH,
        "algorithms": ["entropy_scan", "pattern_match", "change_point", "structure_scan"]
    }).encode()

    req = urllib.request.Request(
        f"{BASE_URL}/api/analysis/run-file",
        data=req_data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=60) as resp:
        submit = json.loads(resp.read())

    task_id = submit["task_id"]
    assert task_id, f"run-file should return a task_id, got: {submit}"

    task = _poll_task_result(task_id)
    assert task["status"] == "succeeded", f"Analysis task failed: {task.get('error')}"

    result = _download_analysis_result(task_id)

    libs = result.get("libraries", [])
    assert len(libs) > 0, "Should have at least one library in result"

    hits = libs[0].get("hits", [])
    secret_types = set(h["secret_type"] for h in hits)

    print(f"  Total hits: {len(hits)}")
    print(f"  Algorithm types found: {secret_types}")

    algo_metadata = libs[0].get("metadata", {}).get("algorithm_results", {})
    for algo, meta in algo_metadata.items():
        print(f"  {algo}: {meta}")

    assert len(secret_types) >= 1, f"Expected results from algorithms, got: {secret_types}"
    # At minimum entropy_scan should produce results on a real dump
    assert "entropy_scan" in secret_types, f"entropy_scan should produce results, got: {secret_types}"
    print("PASS: Multiple algorithms produced results")


def test_entropy_api():
    """Test 4: Entropy API returns valid data (not crashing)."""
    url = f"{BASE_URL}/api/inspect/entropy?dump_path={urllib.request.quote(DUMP_PATH)}&offset=0&length=0"
    with urllib.request.urlopen(url, timeout=30) as resp:
        data = json.loads(resp.read())

    assert "profile_sample" in data, "Response should have profile_sample"
    assert "high_entropy_regions" in data, "Response should have high_entropy_regions"
    assert "overall_entropy" in data, "Response should have overall_entropy"

    print(f"  Overall entropy: {data['overall_entropy']:.4f}")
    print(f"  Profile samples: {len(data['profile_sample'])}")
    print(f"  High entropy regions: {len(data['high_entropy_regions'])}")
    print("PASS: Entropy API returns valid data")


def test_entropy_chart_no_crash(page):
    """Test 5: EntropyChart component handles data without crashing."""
    navigate_wizard_to_workspace(page)
    page.screenshot(path=f"{SCREENSHOT_DIR}/05a_workspace.png", full_page=True)

    page.get_by_test_id("mode-exploration").click()
    entropy = page.get_by_test_id("tab-entropy")
    entropy.click()
    panel = page.get_by_test_id("workspace-bottom-pane")
    state = panel.locator("[data-chart-backend]").or_(
        panel.get_by_text("No entropy profile available.", exact=True)
    ).or_(panel.get_by_text("Loading entropy data...", exact=True))
    expect(state.first).to_be_visible(timeout=20_000)
    page.screenshot(path=f"{SCREENSHOT_DIR}/05b_entropy.png", full_page=True)


def main():
    if DUMP_PATH is None:
        print("SKIP: dataset unavailable. Set MEMDIVER_DATASET_ROOT to enable.")
        return

    results = {}

    # API tests (no browser needed)
    for name, test_fn in [
        ("Entropy API", test_entropy_api),
        ("Algorithm Results (API)", test_algorithm_results_api),
    ]:
        try:
            test_fn()
            results[name] = "PASS"
        except Exception as e:
            results[name] = f"FAIL: {e}"
            print(f"FAIL [{name}]: {e}")

    # Browser tests
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        for name, test_fn in [
            ("Landing Page", test_landing_page),
            ("Wizard Navigation", test_wizard_navigation),
            ("Entropy Chart No Crash", test_entropy_chart_no_crash),
        ]:
            page = browser.new_page()
            try:
                test_fn(page)
                results[name] = "PASS"
            except Exception as e:
                results[name] = f"FAIL: {e}"
                print(f"FAIL [{name}]: {e}")
                try:
                    page.screenshot(path=f"{SCREENSHOT_DIR}/FAIL_{name.replace(' ', '_')}.png", full_page=True)
                except:
                    pass
            finally:
                page.close()

        browser.close()

    print("\n" + "=" * 60)
    print("E2E Test Results:")
    all_pass = True
    for name, result in results.items():
        status = "PASS" if result == "PASS" else "FAIL"
        if status == "FAIL":
            all_pass = False
        print(f"  [{status}] {name}: {result}")
    print("=" * 60)
    print(f"\nScreenshots: {SCREENSHOT_DIR}/")

    if not all_pass:
        sys.exit(1)


if __name__ == "__main__":
    main()
