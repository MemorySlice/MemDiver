import type { Locator, Page } from "@playwright/test";
import { expect } from "@playwright/test";
import { MSL } from "./dataset";

/**
 * The FTUE store (frontend/src/ftue/store.ts) persists "seen" tours to
 * localStorage under this key. Pre-seeding it with entries whose
 * `version` matches the current tour versions makes `shouldShow()`
 * return false, so the driver.js overlay never mounts in the first
 * place. IDs + versions come directly from
 * frontend/src/ftue/tours/*.ts — bump here when those bump.
 */
const FTUE_STORAGE_KEY = "memdiver:ftue:seen";
const FTUE_SEEN_PAYLOAD = [
  { id: "workspace-layout-101", version: 1, seenAt: 0, completed: true },
  { id: "structure-overlay-101", version: 1, seenAt: 0, completed: true },
];

/**
 * Preemptively disable the FTUE tour before the app boots by seeding
 * localStorage via an init script. This runs before every navigation
 * on the page, so reloads and redirects stay covered.
 */
export async function disableFtueViaStorage(page: Page): Promise<void> {
  const payload = JSON.stringify(FTUE_SEEN_PAYLOAD);
  await page.addInitScript(
    ({ key, value }) => {
      try {
        window.localStorage.setItem(key, value);
      } catch {
        /* localStorage unavailable — click-to-dismiss fallback will catch it */
      }
    },
    { key: FTUE_STORAGE_KEY, value: payload },
  );
}

/**
 * Fallback: if the driver.js overlay is present anyway (version bump,
 * storage disabled, race condition), close it by clicking the popover's
 * close button and wait for the overlay SVG to detach.
 */
export async function dismissFtueIfPresent(page: Page): Promise<void> {
  const overlay = page.locator("svg.driver-overlay");
  try {
    // Quick probe — don't block the happy path.
    await overlay.first().waitFor({ state: "attached", timeout: 750 });
  } catch {
    return; // overlay never appeared — FTUE was suppressed.
  }

  const closeBtn = page
    .locator(".driver-popover .driver-popover-close-btn")
    .first();
  if (await closeBtn.isVisible().catch(() => false)) {
    await closeBtn.click();
  } else {
    // Last-ditch: press Escape (driver.js binds Esc to destroy).
    await page.keyboard.press("Escape");
  }

  await overlay.first().waitFor({ state: "detached", timeout: 5_000 });
}

/**
 * Pass the wizard's "Regions" step (shown after Select Data once the path
 * validates).
 *
 * Defaults to choosing "All" categories: that applies no region filter, so
 * every spec driving the wizard through this helper analyses exactly what it
 * did before the step existed. Pass `"defaults"` to keep the heap + stack +
 * unclassified preselection instead.
 */
export async function passRegionsStep(
  page: Page,
  choice: "all" | "defaults" = "all",
): Promise<void> {
  const step = page.getByTestId("region-select-step");
  await expect(step).toBeVisible({ timeout: 20_000 });
  // A raw dump without a layout disables the presets (selection is already
  // "all") once its preview lands, so let the preview settle first and only
  // click the preset when it is actionable.
  await expect(page.getByTestId("region-preview-loading")).toBeHidden({ timeout: 60_000 });
  const allPreset = page.getByTestId("region-all");
  if (choice === "all" && (await allPreset.isEnabled())) {
    await allPreset.click();
  }
  await page.getByRole("button", { name: /^Next$/ }).click();
  await expect(step).toBeHidden({ timeout: 10_000 });
}

/**
 * Drive the landing+wizard UI until the workspace is active for a
 * single-file MSL session. Tests then have the full workspace mounted
 * and can click the data-testid-marked tabs.
 *
 * @param mslPath - Optional path to the MSL file to load. Defaults to
 * the real dataset MSL (`MSL` from ./dataset) so existing callers keep
 * their current behavior; pass a synthetic fixture path to run without
 * the dataset.
 *
 * Assumes the backend is up (playwright.config webServer handles that).
 */
export async function enterWorkspaceWithMsl(
  page: Page,
  mslPath: string = MSL,
  opts: { autoAnalyze?: boolean } = {},
): Promise<void> {
  // Suppress the driver.js welcome tour before the app hydrates. The
  // init script fires on every nav; the post-mount sweep is a belt-and-
  // suspenders fallback for version drift.
  await disableFtueViaStorage(page);

  await page.goto("/");
  await dismissFtueIfPresent(page);
  // Landing -> Wizard
  await page.getByRole("button", { name: /New Session/i }).first().click();

  // Step 1: Select Data — fill the path input with the MSL file path.
  const pathInput = page.getByPlaceholder("Enter path to file or directory");
  await expect(pathInput).toBeVisible({ timeout: 15_000 });
  await pathInput.fill(mslPath);

  // Click Next. The wizard validates via /api/path/info and advances
  // to the Analysis step (MSL is a single file so Directory Type is
  // skipped).
  await page.getByRole("button", { name: /^Next$/ }).click();

  // Step 2: Regions — "All" keeps the historical unfiltered analysis.
  await passRegionsStep(page);

  // Wait for the final step. The wizard defaults to "Auto-Analyze", so the
  // button reads "Start Analysis" here whatever we go on to choose.
  const startBtn = page.getByRole("button", { name: /Start Analysis/i });
  await expect(startBtn).toBeVisible({ timeout: 20_000 });

  // Opt out of Auto-Analyze before starting the workspace. The default
  // "Auto-Analyze" approach kicks off a long-running backend analysis
  // on the 215 MB MSL file (via AnalysisPanel's auto-run effect) that
  // can wedge the backend for later specs. "Inspect Only" enters the
  // workspace without starting analysis; specs that need analysis can
  // trigger it explicitly via the Analysis panel.
  //
  // Pass { autoAnalyze: true } to KEEP the default Auto-Analyze approach so
  // the auto-run effect fires on mount — only safe on small dumps (e.g. the
  // synthetic MSL fixture), never the 215 MB real MSL.
  if (!opts.autoAnalyze) {
    const inspectOnly = page
      .getByRole("button", { name: /^Inspect Only/i })
      .first();
    if (await inspectOnly.isVisible().catch(() => false)) {
      await inspectOnly.click();
    }
  }

  // The button names what will actually happen, so choosing "Inspect Only"
  // renames it. Asserted rather than matched loosely: this fixture is on the
  // inspect path for nearly every spec in the suite, which makes it the right
  // place for a regression in that label to fail loudly.
  const finalBtn = opts.autoAnalyze
    ? startBtn
    : page.getByRole("button", { name: /^Open Workspace$/i });
  await expect(finalBtn).toBeVisible({ timeout: 10_000 });
  await finalBtn.click();

  // Workspace shell: toolbar contains "MemDiver" brand and the side
  // tabs render with data-testid="tab-*".
  await expect(page.locator('[data-testid="tab-bookmarks"]')).toBeVisible({
    timeout: 20_000,
  });

  // The workspace-layout tour auto-starts when the workspace mounts; even
  // with the init script above, a timing race (driver.js mounts before
  // the store reads localStorage) can still pop it. Sweep once more.
  await dismissFtueIfPresent(page);
}

/**
 * Drive the landing+wizard UI for a DIRECTORY selected as a "Dataset", landing
 * in the workspace with the dataset overview mounted (inputMode="dataset").
 * Used to exercise the dataset drill-down (browse runs → open a dump).
 */
export async function enterWorkspaceWithDataset(
  page: Page,
  dirPath: string,
): Promise<void> {
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();

  const pathInput = page.getByPlaceholder("Enter path to file or directory");
  await expect(pathInput).toBeVisible({ timeout: 15_000 });
  await pathInput.fill(dirPath);
  await page.getByRole("button", { name: /^Next$/ }).click();

  // A directory has no Regions step (that is per-file); its steps are
  // Directory Type -> Goal -> Analysis.
  // Directory Type step: choose "Dataset Directory" (also auto-detected), Next.
  await page.getByRole("button", { name: /Dataset Directory/i }).first().click();
  await page.getByRole("button", { name: /^Next$/ }).click();

  // Goal step: "Configure analysis" keeps the classic Analysis step (and so the
  // dataset overview) rather than a hunt / compare / single-capture shortcut.
  const configureAnalysis = page.getByRole("radio", { name: /Configure analysis/i });
  await expect(configureAnalysis).toBeVisible({ timeout: 15_000 });
  await configureAnalysis.check();
  await page.getByRole("button", { name: /^Next$/ }).click();

  // Analysis step: Inspect Only avoids kicking off heavy dataset analysis —
  // and renames the final button, since no analysis is about to start.
  const inspectOnly = page.getByRole("button", { name: /^Inspect Only/i }).first();
  if (await inspectOnly.isVisible().catch(() => false)) {
    await inspectOnly.click();
  }
  await page.getByRole("button", { name: /^Open Workspace$/i }).click();

  await expect(page.locator('[data-testid="dataset-overview"]')).toBeVisible({
    timeout: 20_000,
  });
  await dismissFtueIfPresent(page);
}

/**
 * Switch the mode-banner to "exploration", which unlocks the
 * exploration-only bottom tabs (entropy, consensus, live-consensus,
 * architect, experiment, convergence). The banner is rendered by
 * `<ModeBanner/>` inside the BottomTabs panel; both modes are plain
 * buttons with capitalized labels. Call this after
 * `enterWorkspaceWithMsl` when the tab-under-test is exploration-only.
 */
export async function switchToExplorationMode(page: Page): Promise<void> {
  await page
    .getByRole("button", { name: /^exploration$/i })
    .first()
    .click();
}

/**
 * The pipeline Oracle stage keeps the first-party pcap route inside a
 * `<details>` disclosure that is collapsed by default (StageOracle.tsx), so
 * the pcap dropzone has a zero-size box — "not visible" to Playwright — until
 * the summary is clicked. Opens the disclosure (idempotently) and returns the
 * dropzone, ready to be clicked for the detached filechooser.
 */
export async function revealPcapDropzone(page: Page): Promise<Locator> {
  const disclosure = page.locator('details[data-tour-id="pipeline-oracle-pcap"]');
  const isOpen = await disclosure.evaluate((el) => (el as HTMLDetailsElement).open);
  if (!isOpen) await disclosure.locator("summary").click();
  const dropzone = page.getByTestId("pcap-upload-dropzone");
  await expect(dropzone).toBeVisible();
  return dropzone;
}

/**
 * Lightweight console & response collector. Returns helpers to assert
 * absence of console errors / 5xx responses.
 */
export function installErrorGuards(page: Page) {
  const consoleErrors: string[] = [];
  const serverErrors: string[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("response", (resp) => {
    if (resp.status() >= 500) {
      serverErrors.push(`${resp.status()} ${resp.url()}`);
    }
  });

  return {
    consoleErrors,
    serverErrors,
    assertClean: () => {
      if (consoleErrors.length > 0) {
        throw new Error(
          `Unexpected console errors:\n  ${consoleErrors.join("\n  ")}`,
        );
      }
      if (serverErrors.length > 0) {
        throw new Error(
          `Unexpected 5xx responses:\n  ${serverErrors.join("\n  ")}`,
        );
      }
    },
  };
}
