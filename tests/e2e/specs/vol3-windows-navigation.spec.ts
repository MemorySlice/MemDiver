import { expect, test } from "@playwright/test";
import { existsSync } from "node:fs";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";
import { WIN_IMAGE, windowsIsf } from "./corpus/windows";
import { injectStableStyles, primeTheme, takeShot, VIEWPORT_HERO, waitForSelectedHexByte } from "./screenshots-helpers";

const captureDocs = process.env.MEMDIVER_CAPTURE_IMAGE_SHOTS === "1";

test("Windows process and plugin rows focus the captured bytes and preserve PID scope", async ({ page }) => {
  const isf = windowsIsf();
  test.skip(!existsSync(WIN_IMAGE) || !isf, "set MEMDIVER_WIN_CORPUS to the Windows capture and symbols");
  test.setTimeout(360_000);
  if (captureDocs) {
    await page.setViewportSize(VIEWPORT_HERO);
    await primeTheme(page, "light", false, "verification");
  }
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(WIN_IMAGE);
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("/path/to/kernel.json.xz").fill(isf);
  await page.getByRole("button", { name: /^Apply$/ }).click();
  await page.getByRole("button", { name: "Open image for Volatility 3" }).click();
  await expect(page.getByTestId("image-only-main")).toBeVisible({ timeout: 180_000 });
  await dismissFtueIfPresent(page);

  await page.getByTestId("tab-processes").click();
  const row = page.getByTestId("image-only-process-row").filter({ hasText: /explorer\.exe/i }).first();
  await expect(row).toBeVisible({ timeout: 120_000 });
  const pid = await row.getAttribute("data-pid");
  const physical = page.waitForResponse((response) =>
    response.url().endsWith("/api/image/hex-target") && response.request().postDataJSON().space === "physical");
  await row.click();
  const physicalResponse = await physical;
  expect(physicalResponse.ok()).toBe(true);
  const physicalTarget = await physicalResponse.json();
  await expect(page.locator(".hex-byte.selected").first()).toBeVisible({ timeout: 60_000 });
  await row.getByTestId("image-only-run-on-pid").click();
  await expect(page.getByText(`PID ${pid}`, { exact: true }).first()).toBeVisible();
  await page.getByTestId("plugin-option").filter({ hasText: /windows\.pslist/i }).first().click();
  const request = page.waitForRequest((req) => req.url().endsWith("/api/vol3/exec-view") && req.method() === "POST");
  await page.getByTestId("vol3-exec-view-run").click();
  expect((await request).postDataJSON().args).toEqual(["--pid", pid]);

  const bottom = page.getByTestId("workspace-bottom-pane");
  const result = bottom.getByTestId("synth-exec-row");
  await expect(result).toHaveCount(1, { timeout: 120_000 });
  await expect(result).toContainText(/explorer\.exe/i);
  const mapped = page.waitForResponse((response) =>
    response.url().endsWith("/api/image/hex-target") && response.request().postDataJSON().space === "kernel_va");
  await result.click({ timeout: 15_000 });
  const mappedResponse = await mapped;
  expect(mappedResponse.ok()).toBe(true);
  expect(await mappedResponse.json()).toMatchObject({ view_path: physicalTarget.view_path, offset: physicalTarget.offset });
  await expect(page.locator(".hex-byte.selected").first()).toBeVisible();
  if (captureDocs) {
    await injectStableStyles(page);
    await waitForSelectedHexByte(page, physicalTarget.offset);
    await takeShot(page, "18_image_windows_results");
  }
});
