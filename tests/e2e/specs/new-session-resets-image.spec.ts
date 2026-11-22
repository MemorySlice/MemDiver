import { test, expect, type Page } from "@playwright/test";

import { newSession } from "../fixtures/selectors";
import { syntheticMslAvailable, syntheticMslPath } from "../fixtures/dataset";
import { enterWorkspaceWithMsl, switchToExplorationMode } from "../fixtures/workspace";

/**
 * New Session after an image session must not carry the image over.
 *
 * `resetWizard` cleared every sibling store except the image store, so the
 * previous session's `imagePath` survived the reset and the next workspace
 * could open in the full-image layout. The store is reachable only through the
 * DEV hook (`window.__useImageStore`), which the vite dev server the e2e config
 * spawns provides.
 *
 * Fixture: the committed synthetic MSL. The image panel is never opened, so no
 * real memory image is needed: the bug is store state, not anything the image
 * backend returns.
 */

const SHOTS = process.env.FEFIX_SHOT_DIR ?? "";
const RECOVERY = "__recovery__";
const BACKEND_URL = `http://127.0.0.1:${process.env.BACKEND_PORT ?? "8091"}`;

const imagePathOf = (page: Page) =>
  page.evaluate(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    () => (window as any).__useImageStore.getState().imagePath as string,
  );

test.describe("new session after an image session", () => {
  test.skip(!syntheticMslAvailable, "Synthetic MSL fixture missing.");

  test.afterAll(async ({ request }) => {
    // Discarding below writes the reserved recovery copy; it is this spec's own.
    await request.delete(`${BACKEND_URL}/api/sessions/${encodeURIComponent(RECOVERY)}`);
  });

  test("the image path does not survive New Session", async ({ page }) => {
    test.setTimeout(120_000);
    await enterWorkspaceWithMsl(page, syntheticMslPath);
    await switchToExplorationMode(page);

    await page.evaluate(() => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const image = (window as any).__useImageStore.getState();
      image.setImagePath("/images/previous-session.lime");
      image.setIsfPath("/images/previous-session.isf.json");
      image.setCaseDir("/images/case");
    });
    expect(await imagePathOf(page)).toBe("/images/previous-session.lime");

    await page.locator(newSession.button).click();
    await page.locator(newSession.discard).click();
    await expect(
      page.getByRole("heading", { name: "Continue a session", exact: true }),
    ).toBeVisible();
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/b2-landing-after-new-session.png` });

    expect(await imagePathOf(page)).toBe("");
    const rest = await page.evaluate(() => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const { isfPath, caseDir } = (window as any).__useImageStore.getState();
      return { isfPath, caseDir };
    });
    expect(rest).toEqual({ isfPath: "", caseDir: "" });

    // And the next workspace is the ordinary one, not the image layout.
    await enterWorkspaceWithMsl(page, syntheticMslPath);
    await expect(page.getByTestId("image-panel")).toHaveCount(0);
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/b2-next-workspace.png` });
  });
});
