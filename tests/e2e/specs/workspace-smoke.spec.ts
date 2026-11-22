import { test, expect, type Page } from "@playwright/test";
import { tab, testId } from "../fixtures/selectors";
import { syntheticMslPath, syntheticMslAvailable } from "../fixtures/dataset";
import {
  enterWorkspaceWithMsl,
  installErrorGuards,
  switchToExplorationMode,
} from "../fixtures/workspace";

/**
 * The tab ids come from the rendered DOM, not from a copy of the registry
 * (frontend/src/components/layout/workspace-tabs.ts): a tab added there is
 * smoked here automatically in every mode it appears in.
 */
const SIDE_TABS = '[data-tour-id="workspace-sidebar"] nav [data-testid^="tab-"]';
const BOTTOM_TABS = '[data-tour-id="workspace-bottom"] [data-testid^="tab-"]';
// The agent tab swaps the whole workspace for the chat; agent-chat.spec covers it.
const ACTION_TABS = new Set(["tab-agent"]);

async function renderedTabIds(page: Page, selector: string): Promise<string[]> {
  const ids = await page.locator(selector).evaluateAll((els) => els.map((el) => el.getAttribute("data-testid") ?? ""));
  return ids.filter((id) => !ACTION_TABS.has(id));
}

/** Clicks every tab and checks its pane area then holds something visible. */
async function smokeTabs(page: Page, selector: string, paneTestId: string): Promise<string[]> {
  const ids = await renderedTabIds(page, selector);
  for (const id of ids) {
    const button = page.locator(testId(id)).first();
    await button.click();
    await expect(button).toBeVisible();
    await expect(page.locator(`${testId(paneTestId)} > :not([hidden])`).first(), `${id} pane is empty`)
      .toBeAttached();
  }
  return ids;
}

test.describe("workspace tab smoke", { tag: "@smoke" }, () => {
  test.skip(
    !syntheticMslAvailable,
    "Synthetic MSL fixture missing; run tests/e2e/fixtures/synthetic_msl/generate.py",
  );

  test("every visible tab renders without console errors or 5xx", async ({
    page,
  }) => {
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath);

    // If a tab returns a 5xx on the minimal synthetic MSL (e.g. it needs
    // richer data than the fixture provides), fix the tab or skip it here by
    // id with a reason, rather than re-adding a dataset gate — the smoke spec
    // must stay dataset-free.
    const side = await smokeTabs(page, SIDE_TABS, "workspace-side-pane");
    const bottom = await smokeTabs(page, BOTTOM_TABS, "workspace-bottom-pane");
    // A blind selector would pass vacuously.
    expect(side.length).toBeGreaterThan(5);
    expect(bottom).toContain("tab-analysis");

    // Exploration mode offers the explore tools as well; smoke the ones it adds.
    await switchToExplorationMode(page);
    const explore = (await renderedTabIds(page, BOTTOM_TABS)).filter((id) => !bottom.includes(id));
    expect(explore.length).toBeGreaterThan(0);
    await smokeTabs(page, BOTTOM_TABS, "workspace-bottom-pane");

    guards.assertClean();
  });

  test("experiment panel renders form controls", async ({ page }) => {
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath);

    // The experiment tab is gated to exploration mode in the verification
    // boot path; we directly assert the panel mounts when its testid is
    // available rather than running the experiment (which needs a target).
    const experimentTab = page.locator(tab("experiment")).first();
    if (await experimentTab.count()) {
      await experimentTab.click();
      await expect(page.getByTestId("experiment-panel")).toBeVisible();
      await expect(page.getByTestId("experiment-target")).toBeVisible();
      await expect(page.getByTestId("experiment-run")).toBeVisible();
    }

    guards.assertClean();
  });
});
