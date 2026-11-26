import { test, expect } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import { datasetAvailable } from "../fixtures/dataset";
import { enterWorkspaceWithMsl } from "../fixtures/workspace";

test.describe("Key hunt workspace", { tag: "@requires-dataset" }, () => {
  test.skip(!datasetAvailable, "Dataset not present.");
  test("mounts without errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("response", (res) => {
      if (res.status() >= 500) errors.push(`${res.status()} ${res.url()}`);
    });
    await enterWorkspaceWithMsl(page);
    await page.locator(tab("pipeline")).first().click();
    await expect(page.locator(tab("pipeline")).first()).toBeVisible();
    const main = page.locator('[data-tour-id="workspace-main"]');
    await expect(main.getByRole("heading", { name: "Key hunt", exact: true })).toBeVisible();
    await main.getByRole("button", { name: "Memory view", exact: true }).click();
    await expect(main.getByRole("heading", { name: "Key hunt", exact: true })).toBeHidden();
    await main.getByRole("button", { name: "Key hunt", exact: true }).click();
    await expect(main.getByRole("heading", { name: "Key hunt", exact: true })).toBeVisible();
    expect(errors).toEqual([]);
  });
});
