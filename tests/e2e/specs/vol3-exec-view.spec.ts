import { test, expect, type Page } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";
import { injectStableStyles, primeTheme, takeShot, VIEWPORT_HERO, waitForSelectedHexByte } from "./screenshots-helpers";

const captureDocs = process.env.MEMDIVER_CAPTURE_IMAGE_SHOTS === "1";

/**
 * Run a MemDiver plugin on the full image from the Vol3 tab: kernel view -> Vol3 -> pick
 * `linux.dmcrypt` (MemDiver group) -> Run (a `vol` subprocess job) -> the three ground-truth keys.
 *
 * Needs the v2b capture and its ISF (`MEMDIVER_SECRETS_CORPUS`).
 */
const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
const STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic";
const IMAGE = path.join(CORPUS, `${STEM}.lime`);
const ISF = path.join(CORPUS, `${STEM}.isf.json`);
const SHOTS = process.env.EXEC_VIEW_SHOT_DIR ?? "";

async function openKernelView(page: Page, applyExplicitProfile = false) {
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(IMAGE);
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("/path/to/kernel.json.xz").fill(ISF);
  await page.getByRole("button", { name: applyExplicitProfile ? /^Apply$/ : "Find or build profile" }).click();
  if (!applyExplicitProfile) {
    await expect(page.getByTestId("probe-profile")).toHaveText(/^Found /, { timeout: 300_000 });
    await page.getByRole("button", { name: /^Next$/ }).click();
  }
  if (captureDocs && applyExplicitProfile) {
    await expect(page.getByRole("button", { name: /^Open kernel view$/ })).toBeVisible();
    await injectStableStyles(page);
    await takeShot(page, "14_image_profile", page.getByRole("dialog"));
  }
  await page.getByPlaceholder("optional, default ~/.memdiver/cases/<name>").fill(`execview-${Date.now()}`);
  await page.getByRole("button", { name: /^Open kernel view$/ }).click();
  await expect(page.getByTestId("image-panel")).toBeVisible({ timeout: 180_000 });
  await dismissFtueIfPresent(page);
  await expect(page.getByTestId("breadcrumb-kernel")).toHaveAttribute("aria-current", "page", { timeout: 120_000 });
}

test.describe("run a MemDiver plugin on a full image (Vol3 tab)", () => {
  test.skip(!CORPUS || !existsSync(IMAGE) || !existsSync(ISF),
    "set MEMDIVER_SECRETS_CORPUS to the published corpus (v2b .lime + .isf.json)");
  test.setTimeout(600_000);

  test("opens the captured kernel banner and links process selection to the plugin picker", async ({ page }) => {
    if (captureDocs) {
      await page.setViewportSize(VIEWPORT_HERO);
      await primeTheme(page, "light", false, "verification");
    }
    await openKernelView(page, true);
    await expect(page.getByTestId("probe-banner")).toContainText("Linux version", { timeout: 60_000 });
    await expect(page.locator(".hex-byte.selected").first()).toBeVisible({ timeout: 60_000 });
    if (captureDocs) {
      await waitForSelectedHexByte(page);
      await takeShot(page, "15_image_kernel_banner");
    }

    let releaseListing: () => void = () => {};
    const listingGate = new Promise<void>((resolve) => { releaseListing = resolve; });
    await page.route(/\/api\/image\/processes(?:\?|$)/, async (route) => {
      await listingGate;
      await route.continue();
    });
    try {
      await page.getByTestId("tab-processes").click();
      const dialog = page.getByRole("dialog", { name: /loading processes/i });
      await expect(dialog).toBeVisible();
      await dialog.getByRole("button", { name: /continue in background/i }).click();
      await expect(dialog).toBeHidden();
    } finally {
      releaseListing();
    }
    const process = page.getByTestId("process-select").first();
    await expect(process).toBeVisible({ timeout: 60_000 });
    const pid = Number((await process.getAttribute("aria-label"))?.match(/\d+$/)?.[0]);
    expect(pid).toBeGreaterThan(0);
    const processTarget = page.waitForResponse((response) =>
      response.url().endsWith("/api/image/hex-target") && response.request().postDataJSON().space === "kernel_va");
    await process.click();
    const processResponse = await processTarget;
    expect(processResponse.ok()).toBe(true);
    const processLocation = await processResponse.json();
    await expect(process).toHaveAttribute("aria-pressed", "true");
    if (captureDocs) {
      await waitForSelectedHexByte(page, processLocation.offset);
      await takeShot(page, "16_image_processes");
    }
    await process.click({ button: "right" });
    await expect(page.getByTestId("tab-vol3")).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByText(/^PID \d+$/).first()).toBeVisible();
    await page.getByTestId("tab-vol3-runs").click();
    const grid = page.getByTestId("vol3-results-scroll");
    const resize = grid.getByRole("separator", { name: "Resize PID column" });
    await expect(resize).toBeVisible();
    const width = Number(await resize.getAttribute("aria-valuenow"));
    const columnWidth = () => resize.evaluate((element) => element.parentElement!.getBoundingClientRect().width);
    const before = await columnWidth();
    await resize.press("ArrowRight");
    await expect(resize).toHaveAttribute("aria-valuenow", String(width + 16));
    await expect.poll(columnWidth).toBeGreaterThan(before);

    await page.getByTestId("plugin-option").filter({ hasText: /linux\.pslist/i }).first().click();
    const run = page.waitForRequest((request) => request.url().endsWith("/api/vol3/run") && request.method() === "POST");
    await page.getByTestId("vol3-run").click();
    expect((await run).postDataJSON().args).toMatchObject({ pid: [pid] });
    const results = page.getByTestId("workspace-bottom-pane");
    await expect(results.getByRole("heading", { name: /linux\.pslist/i })).toBeVisible();
    const result = results.getByTestId("vol3-row");
    await expect(result).toHaveCount(1);
    const pluginTarget = page.waitForResponse((response) => response.url().endsWith("/api/image/hex-target"));
    await result.click({ timeout: 15_000 });
    const pluginResponse = await pluginTarget;
    expect(pluginResponse.ok()).toBe(true);
    expect(await pluginResponse.json()).toMatchObject(processLocation);
    if (captureDocs) {
      await waitForSelectedHexByte(page, processLocation.offset);
      await takeShot(page, "17_image_vol3_results");
    }
  });

  test("linux.dmcrypt from the MemDiver group yields the three ground-truth keys", async ({ page }) => {
    await openKernelView(page);
    await page.getByTestId("tab-vol3").click();

    const memdiver = page.getByTestId("plugin-group-memdiver");
    await expect(memdiver).toBeVisible({ timeout: 60_000 });
    await page.getByTestId("plugin-group-volatility3").getByTestId("plugin-runner-badge").first().waitFor();
    await memdiver.getByTestId("plugin-option").filter({ hasText: "linux.dmcrypt" }).first().click();

    await expect(page.getByTestId("vol3-exec-view-form")).toBeVisible();
    await page.getByTestId("vol3-exec-view-run").click();

    const rows = page.getByTestId("synth-exec-row");
    await expect(rows).toHaveCount(3, { timeout: 300_000 });
    const text = await page.getByTestId("synth-exec-table").innerText();
    for (const key of ["gt_luks1", "gt_luks2", "gt_veracrypt"]) expect(text).toContain(key);
    await expect(page.getByTestId("vol3-exec-view-command")).toContainText("linux.dmcrypt");
    await expect(page.getByTestId("vol3-exec-view-facts")).toContainText("view's profile");

    if (SHOTS) {
      mkdirSync(SHOTS, { recursive: true });
      await page.screenshot({ path: path.join(SHOTS, "vol3-exec-view-dmcrypt.png") });
    }
  });
});
