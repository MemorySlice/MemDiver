import { test, expect } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

/**
 * "Find and prove keys" on a sibling group of the acquired-secrets capture v2b: the blind
 * discovery job over the dropbear group fills the candidate table's Proven / Oracle
 * columns, and "Export as Volatility 3 plugin" opens the synthesize dialog with ONE key
 * per member (read back from each member's memory and checked against the proof's key_id).
 *
 * Needs the capture (`MEMDIVER_SECRETS_CORPUS`, see docs/vol3/VALIDATION.md) and skips
 * without it. Discovery is a real backend job (differential + oracle sweep of every
 * member, ~2 min on dropbear), hence the long timeouts. `SIBLINGS_SHOT_DIR` saves
 * screenshots. No key byte is read into the test: the secrets are only counted.
 */
const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
const STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic";
const IMAGE = path.join(CORPUS, `${STEM}.lime`);
const ISF = path.join(CORPUS, `${STEM}.isf.json`);
const SHOTS = process.env.SIBLINGS_SHOT_DIR ?? "";

const shot = async (target: { screenshot: (o: { path: string }) => Promise<unknown> }, name: string) => {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await target.screenshot({ path: path.join(SHOTS, name) });
};

test.describe("image siblings: find and prove keys", () => {
  test.skip(!CORPUS || !existsSync(IMAGE) || !existsSync(ISF),
    "set MEMDIVER_SECRETS_CORPUS to the v2b capture");
  test.setTimeout(900_000);
  test.use({ viewport: { width: 1600, height: 1000 } });

  test("discovers proven dropbear keys and exports one with a key per member", async ({ page }) => {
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
    await expect(page.getByTestId("probe-format")).toBeVisible({ timeout: 120_000 });
    await expect(page.getByRole("status").filter({ hasText: /Probing/ })).toHaveCount(0, { timeout: 120_000 });

    await page.getByTestId("tab-processes").click();
    await page.getByTestId("siblings-find").click();
    const dropbear = page.getByTestId("sibling-group")
      .filter({ has: page.getByTestId("sibling-group-title").filter({ hasText: "dropbear" }) });
    await expect(dropbear).toBeVisible({ timeout: 300_000 });

    await dropbear.getByTestId("sibling-discover").click();
    await expect(dropbear.getByTestId("sibling-discover-progress")).toBeVisible();
    const verdict = dropbear.getByTestId("sibling-discover-verdict");
    await expect(verdict).toBeVisible({ timeout: 720_000 });
    await expect(verdict).toHaveAttribute("data-verdict", "recovered");
    await shot(dropbear, "discover-after-run.png");

    // Leaving the tab and coming back keeps the discovery result (the group list itself is
    // component state, so "Find siblings" re-lists the groups); nothing restarts the discovery.
    await page.getByTestId("tab-image").click();
    await page.getByTestId("tab-processes").click();
    await page.getByTestId("siblings-find").click();
    await expect(dropbear).toBeVisible({ timeout: 300_000 });
    await expect(dropbear.getByTestId("sibling-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    await expect(dropbear.getByTestId("sibling-discover-progress")).toHaveCount(0);
    await expect(dropbear.getByTestId("sibling-discover")).toBeEnabled();
    await shot(dropbear, "discover-after-tab-switch.png");

    const proven = dropbear.locator('[data-testid="sibling-proven-cell"][data-proven="proven"]');
    expect(await proven.count()).toBeGreaterThan(0);
    await expect(dropbear.getByTestId("sibling-oracle-cell").first()).not.toHaveText("—");

    // The differential's ranked rows then say which regions an oracle proved.
    await dropbear.getByTestId("sibling-run-diff").click();
    const switchAndCompare = page.getByRole("button", { name: "Switch and compare" });
    if (await switchAndCompare.isVisible()) await switchAndCompare.click();
    await expect(dropbear.getByTestId("sibling-candidate-row").first()).toBeVisible({ timeout: 480_000 });
    const rows = dropbear.getByTestId("sibling-candidate-row");
    await expect(rows.locator('[data-proven="proven"]').first()).toBeVisible();
    await expect(rows.locator('[data-proven="unverified"]').first()).toBeVisible();
    // Every proven slot names its own key (label + short key_id): two slots are two keys
    // unless one is marked as the same key as another.
    const slots = await dropbear.getByTestId("sibling-proven-slot").evaluateAll((els) => els.map((e) => ({
      slot: (e as HTMLElement).dataset.slot, keyId: (e as HTMLElement).dataset.keyId,
      same: e.querySelector('[data-testid="sibling-same-key"]') !== null, text: e.textContent })));
    console.log("proven slots:", JSON.stringify(slots));
    const distinct = slots.filter((s) => !s.same);
    expect(new Set(distinct.map((s) => s.keyId)).size).toBe(distinct.length);
    const scroller = dropbear.getByTestId("sibling-diff-result").locator(".overflow-x-auto");
    // Scroll the narrow panel's table to its right end (Proven, Oracle, export) on a proven row.
    await rows.locator('[data-proven="proven"]').first().scrollIntoViewIfNeeded();
    await scroller.evaluate((el) => {
      const cell = el.querySelector('[data-testid="sibling-proven-cell"]') as HTMLElement;
      el.scrollLeft = Math.min(cell.offsetLeft, el.scrollWidth - el.clientWidth);
    });
    await shot(dropbear, "discover-proven-table.png");
    await shot(page, "discover-page.png");
    if (SHOTS) await page.screenshot({ path: path.join(SHOTS, "discover-fullpage.png"), fullPage: true });

    const exportButton = dropbear.locator('[data-testid="sibling-export-plugin"]:enabled').first();
    await exportButton.click();
    const dialog = page.getByTestId("synth-dialog");
    await expect(dialog).toBeVisible({ timeout: 60_000 });
    const secrets = dialog.getByTestId("synth-dump-secret");
    const count = await secrets.count();
    expect(count).toBeGreaterThanOrEqual(2);
    // Each dump has its own, non-empty key: compared by length / distinctness only.
    const shape = await secrets.evaluateAll((els) => {
      const values = els.map((e) => (e as HTMLInputElement).value);
      return { filled: values.filter((v) => v.length > 0).length, distinct: new Set(values).size,
        types: [...new Set(els.map((e) => (e as HTMLInputElement).type))] };
    });
    expect(shape).toEqual({ filled: count, distinct: count, types: ["password"] });
    await expect(dialog.getByTestId("synth-per-dump-prefilled")).toBeVisible();
    await shot(page, "discover-export-dialog.png");
  });
});
