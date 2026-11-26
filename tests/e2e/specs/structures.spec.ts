import { test, expect } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import { datasetAvailable, syntheticMslPath } from "../fixtures/dataset";
import { enterWorkspaceWithMsl } from "../fixtures/workspace";

test.describe("Structures side tab mounts", { tag: "@requires-dataset" }, () => {
  test.skip(!datasetAvailable, "Dataset not present.");
  test("mounts without errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("response", (res) => {
      if (res.status() >= 500) errors.push(`${res.status()} ${res.url()}`);
    });
    await enterWorkspaceWithMsl(page);
    await page.locator(tab("structures")).first().click();
    await expect(page.locator(tab("structures")).first()).toBeVisible();
    await page.waitForTimeout(800);
    expect(errors).toEqual([]);
  });

  test("applying a structure overlays the hex viewer", async ({ page }) => {
    await enterWorkspaceWithMsl(page);

    // A structure applies at the cursor offset, so set the cursor by clicking
    // a byte in the hex viewer first.
    await page.locator('.hex-byte[data-col="hex"]').first().click();

    await page.locator(tab("structures")).first().click();
    const applyBtn = page.locator('[data-tour-id="structure-apply-button"]').first();
    await expect(applyBtn).toBeVisible({ timeout: 10_000 });
    await applyBtn.click();

    // The applied structure's fields become `type: "structure"` highlight
    // regions, which paint `highlight-structure` onto the covered hex cells.
    await expect(page.locator(".hex-byte.highlight-structure").first()).toBeVisible({
      timeout: 10_000,
    });
  });
});

test("filters, applies and clears a built-in structure with keyboard navigation", async ({ page }) => {
  await enterWorkspaceWithMsl(page, syntheticMslPath, { autoAnalyze: false });
  await page.locator('.hex-byte[data-col="hex"]').first().click();
  await page.locator(tab("structures")).first().click();
  const library = page.locator('[data-tour-id="structures-panel"]');
  const filter = library.getByRole("textbox", { name: "Filter by name or protocol" });
  await filter.fill("does-not-exist");
  await expect(library.getByText("No structures match this filter.")).toBeVisible();
  await filter.fill("aes128_key");
  const entry = library.getByRole("article").filter({ hasText: "aes128_key" });
  await expect(entry.getByRole("button", { name: "Delete" })).toHaveCount(0);
  const downloadEvent = page.waitForEvent("download");
  await entry.getByRole("button", { name: "Export JSON" }).click();
  expect((await downloadEvent).suggestedFilename()).toBe("aes128_key.json");
  await entry.getByRole("button", { name: "Apply" }).click();

  const highlights = page.locator(".hex-byte.highlight-structure");
  await expect(highlights.first()).toBeVisible();
  const inspector = page.locator('[data-tour-id="structure-overlay-panel"]');
  const field = inspector.locator('button[aria-pressed="false"]').first();
  await field.press("Enter");
  await expect(inspector.getByRole("button", { pressed: true })).toBeVisible();
  await inspector.getByRole("button", { name: "Clear" }).click();
  await expect(highlights).toHaveCount(0);
});
