import { test, expect, type Page } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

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

async function openKernelView(page: Page) {
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(IMAGE);
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("/path/to/kernel.json.xz").fill(ISF);
  await page.getByRole("button", { name: "Find or build profile" }).click();
  await expect(page.getByTestId("probe-profile")).toHaveText(/^Found /, { timeout: 300_000 });
  await page.getByRole("button", { name: /^Next$/ }).click();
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
