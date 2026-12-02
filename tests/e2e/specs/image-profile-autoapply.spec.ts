import { test, expect } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

/**
 * A memory image with NO cached profile: "Find or build profile" must leave the wizard card
 * resolved (Found, pakunoda) and the kernel view must open with that profile; in the workspace
 * of a profile-less kernel view, "Extract profile" must reopen the view with the profile.
 *
 * Needs the v2b capture (`MEMDIVER_SECRETS_CORPUS`) and an EMPTY profile cache: the e2e home
 * (`MEMDIVER_E2E_HOME`, which also holds the cache via XDG_DATA_HOME) must be fresh.
 */
const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
const STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic";
const IMAGE = path.join(CORPUS, `${STEM}.lime`);
const SHOTS = process.env.AUTOAPPLY_SHOT_DIR ?? "";

async function startImageWizard(page: import("@playwright/test").Page) {
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(IMAGE);
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: "Next" }).click();
}

async function shot(page: import("@playwright/test").Page, name: string) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, name) });
}

test.describe.serial("image profile auto-apply (empty cache)", () => {
  test.skip(!CORPUS || !existsSync(IMAGE), "set MEMDIVER_SECRETS_CORPUS to the v2b capture");
  test.setTimeout(600_000);

  test("wizard: find or build profile resolves the card and opens the kernel view with it", async ({ page }) => {
    await startImageWizard(page);
    await expect(page.getByTestId("probe-profile")).not.toContainText(/Found/);
    await page.getByRole("button", { name: "Find or build profile" }).click();
    const profile = page.getByTestId("probe-profile");
    await expect(profile).toContainText(/Found \((pakunoda|cache)(, built with pakunoda)?\)/, { timeout: 300_000 });
    await expect(page.getByTestId("probe-sha")).toContainText(/[0-9a-f]{64}/);
    await expect(page.getByTestId("probe-banner")).toContainText(/Linux version/);
    await shot(page, "wizard-found.png");

    await page.getByRole("button", { name: "Next" }).click();
    await page.getByRole("button", { name: /open kernel/i }).click();
    await expect(page.getByTestId("image-panel")).toBeVisible({ timeout: 180_000 });
    await dismissFtueIfPresent(page);
    await expect(page.getByTestId("profile-in-use")).toContainText(/Profile in use:.*pakunoda/i, { timeout: 120_000 });
    await expect(page.getByTestId("tab-processes")).toBeVisible();
    await shot(page, "workspace-profile-in-use.png");
  });

  test("workspace: Extract profile reopens a profile-less kernel view with the profile", async ({ page }) => {
    await startImageWizard(page);
    await page.getByRole("button", { name: "Next" }).click();
    // Cache is now filled by test 1, so choose the deliberate no-profile route for a profile-less view.
    await page.getByRole("radio").nth(2).check();
    await page.getByRole("button", { name: "Walk page tables" }).click();
    await expect(page.getByTestId("image-panel")).toBeVisible({ timeout: 180_000 });
    await dismissFtueIfPresent(page);
    await expect(page.getByTestId("profile-in-use")).toContainText(/No profile in this view/, { timeout: 120_000 });
    await shot(page, "workspace-no-profile.png");
    await page.getByRole("button", { name: /^Extract profile/ }).click();
    await expect(page.getByTestId("profile-in-use")).toContainText(/Profile in use:.*pakunoda/i, { timeout: 300_000 });
    await expect(page.getByLabel(/ISF file/)).toHaveValue(/pakunoda\.isf\.json$/);
    await shot(page, "workspace-extract-applied.png");
  });
});
