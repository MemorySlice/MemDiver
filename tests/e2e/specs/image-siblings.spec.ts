import { test, expect } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

/**
 * Image panel "Siblings" section on the acquired-secrets capture v2b: find the sibling
 * groups, run the differential for dropbear and jump a candidate row to a member's VA.
 *
 * Needs the capture (`MEMDIVER_SECRETS_CORPUS`, see docs/vol3/VALIDATION.md) and skips
 * without it. The differential is a real backend job (consensus over the members), hence
 * the long timeouts.
 */
const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
const STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic";
const IMAGE = path.join(CORPUS, `${STEM}.lime`);
const ISF = path.join(CORPUS, `${STEM}.isf.json`);
const SHOTS = process.env.SIBLINGS_SHOT_DIR ?? "";

test.describe("image siblings", () => {
  test.skip(!CORPUS || !existsSync(IMAGE) || !existsSync(ISF),
    "set MEMDIVER_SECRETS_CORPUS to the v2b capture");
  test.setTimeout(600_000);

  test("find siblings, run the dropbear differential, jump to a member VA", async ({ page }) => {
    await disableFtueViaStorage(page);
    await page.goto("/");
    await dismissFtueIfPresent(page);
    await page.getByRole("button", { name: /New Session/i }).first().click();
    await page.getByPlaceholder("Enter path to file or directory").fill(IMAGE);
    await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
    await page.getByRole("button", { name: "Next" }).click();
    await page.getByLabel(/ISF file/).fill(ISF);
    await page.getByRole("button", { name: "Find or build profile" }).click();
    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.getByRole("button", { name: /open kernel/i })).toBeEnabled({ timeout: 120_000 });
    await page.getByRole("button", { name: /open kernel/i }).click();
    await expect(page.getByTestId("image-panel")).toBeVisible({ timeout: 120_000 });
    await dismissFtueIfPresent(page);

    // Let the workspace probe finish first: the backend has been seen to die (SIGTRAP) when a
    // probe with the ISF overlaps the sibling job on the 4 GB image.
    await expect(page.getByTestId("probe-format")).toBeVisible({ timeout: 120_000 });
    await expect(page.getByRole("status").filter({ hasText: /Probing/ })).toHaveCount(0, { timeout: 120_000 });

    await page.getByTestId("tab-processes").click();

    // Nothing is computed until asked.
    await expect(page.getByTestId("sibling-group")).toHaveCount(0);
    await page.getByTestId("siblings-find").click();
    const dropbear = page.getByTestId("sibling-group")
      .filter({ has: page.getByTestId("sibling-group-title").filter({ hasText: "dropbear" }) });
    await expect(dropbear).toBeVisible({ timeout: 300_000 });
    await expect(dropbear.getByTestId("sibling-shape")).toContainText("forked");
    expect(await dropbear.getByTestId("sibling-member").count()).toBeGreaterThanOrEqual(2);

    await dropbear.getByTestId("sibling-run-diff").click();
    await page.getByRole("button", { name: "Switch and compare" }).click();
    const table = dropbear.getByTestId("sibling-candidate-table");
    await expect(table).toBeVisible({ timeout: 480_000 });
    await expect(dropbear.getByTestId("sibling-regime")).toContainText("module_relative");
    const rows = dropbear.getByTestId("sibling-candidate-row");
    expect(await rows.count()).toBeGreaterThan(0);
    if (SHOTS) {
      mkdirSync(SHOTS, { recursive: true });
      await dropbear.screenshot({ path: path.join(SHOTS, "siblings-differential.png") });
    }

    // A row opens that member's view in the workspace (its VA is a per-member address).
    await rows.first().click();
    await expect(page.getByTestId("hex-status-byte")).toBeVisible({ timeout: 60_000 });
  });
});
