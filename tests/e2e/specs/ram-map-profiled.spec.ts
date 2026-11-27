import { existsSync } from "node:fs";
import { test, expect } from "@playwright/test";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

const image = process.env.MEMDIVER_RAM_MAP_IMAGE ?? "";
const isf = process.env.MEMDIVER_RAM_MAP_ISF ?? "";

test.describe("profiled RAM map", () => {
  test.skip(!image || !isf || !existsSync(image) || !existsSync(isf),
    "set MEMDIVER_RAM_MAP_IMAGE and MEMDIVER_RAM_MAP_ISF to a Linux x86-64 capture and its profile");
  test.setTimeout(600_000);

  test("build the index and follow shared frames through the scatter and process hex", async ({ page }) => {
    await disableFtueViaStorage(page);
    await page.goto("/");
    await dismissFtueIfPresent(page);
    await page.getByRole("button", { name: /New Session/i }).first().click();
    await page.getByPlaceholder("Enter path to file or directory").fill(image);
    await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
    await page.getByRole("button", { name: /^Next$/ }).click();
    await page.getByPlaceholder("/path/to/kernel.json.xz").fill(isf);
    await page.getByRole("button", { name: "Find or build profile" }).click();
    await expect(page.getByTestId("probe-profile")).toHaveText(/^Found /, { timeout: 120_000 });
    await page.getByRole("button", { name: /^Next$/ }).click();
    await page.getByPlaceholder("optional, default ~/.memdiver/cases/<name>")
      .fill(`ram-map-browser-test-${Date.now()}`);
    await page.getByRole("button", { name: /^Open kernel view$/ }).click();

    const entry = page.getByRole("button", { name: /^Open RAM Map$/i });
    await expect(entry).toBeVisible({ timeout: 120_000 });
    await dismissFtueIfPresent(page);
    await entry.click();
    const map = page.getByRole("region", { name: "RAM map" });
    await expect(map.getByText("Capture coverage", { exact: true })).toBeVisible({ timeout: 120_000 });

    const tileAnswer = page.waitForResponse((response) => response.url().includes("/api/image/ram-map/tiles?"),
      { timeout: 180_000 });
    await map.getByRole("button", { name: "Build mapping index" }).click();
    const tileResponse = await tileAnswer;
    expect(tileResponse.ok()).toBe(true);
    const tiles: { spaces: [number, string][] } = await tileResponse.json();
    expect(tiles.spaces.length).toBeGreaterThan(1);

    await map.getByText("Mapping relationships", { exact: true }).click();
    await map.getByLabel("First PID", { exact: true }).fill(String(tiles.spaces[0][0]));
    let sharedFrames = 0;
    for (const [pid] of tiles.spaces.slice(1, 10)) {
      await map.getByLabel("Second PID", { exact: true }).fill(String(pid));
      const answer = page.waitForResponse((response) => response.url().includes("/api/image/ram-map/overlap?"));
      await map.getByRole("button", { name: "Explain overlap" }).click();
      const response = await answer;
      expect(response.ok()).toBe(true);
      const overlap: { shared_frames: number } = await response.json();
      sharedFrames = overlap.shared_frames;
      if (sharedFrames > 0) break;
    }
    expect(sharedFrames).toBeGreaterThan(0);
    await expect(map.getByText(/share .* observed captured frames/)).toBeVisible();

    const aliasAnswer = page.waitForResponse((response) => response.url().includes("/api/image/ram-map/page?"));
    await map.getByRole("table").first().locator("tbody button").first().click();
    const aliases: { mappings: [number, string][] } = await (await aliasAnswer).json();
    expect(aliases.mappings.length).toBeGreaterThan(1);
    const [pid, va] = aliases.mappings[0];
    const evidence = map.getByRole("region", { name: "Frame evidence" });
    await evidence.getByRole("button", { name: "Check allocator, cache and entropy" }).click();
    await expect(evidence.getByText(/Entropy .*4096 captured bytes/)).toBeVisible({ timeout: 30_000 });

    await map.getByLabel("PID", { exact: true }).fill(String(pid));
    await map.getByLabel("Virtual start (hex)").fill(va);
    await map.getByRole("button", { name: "Show physical fragments" }).click();
    await expect(map.getByText(/4,096 of 4,096 bytes resolved/)).toBeVisible();
    await map.getByRole("button", { name: "Pin fragments on map" }).click();
    const pinned = map.getByRole("button", { name: /Pinned fragment in cell/ }).first();
    await expect(pinned).toBeVisible();
    const hexTarget = page.waitForResponse((response) => response.url().endsWith("/api/image/ram-map/hex-target"));
    await map.getByRole("button", { name: "Open range in process hex" }).click();
    expect(await (await hexTarget).json()).toMatchObject({ view: "vas", length: 4096 });
    await expect(page.locator(".hex-byte.selected").first()).toBeVisible({ timeout: 30_000 });
    await expect(pinned).toBeVisible();
    await expect(map.getByText(/4,096 of 4,096 bytes resolved/)).toBeVisible();

    await map.getByRole("button", { name: "Back to image" }).click();
    await expect(entry).toBeVisible();
  });
});
