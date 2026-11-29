import { readFileSync } from "node:fs";
import { test, expect, type Page } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import { winheapExpectedPath, winheapMslAvailable, winheapMslPaths } from "../fixtures/dataset";
import { enterWorkspaceWithMsl, installErrorGuards } from "../fixtures/workspace";

/**
 * The Windows heap method, through the real wizard and a real worker.
 *
 * Mirrors pipeline-scudo.spec.ts. The committed runs are Windows segment heaps
 * whose secret block moves every run, so a verified hit proves the block
 * consensus ran. The oracle stage is set through the store, as in the Scudo
 * spec, because its upload and dry-run flow has its own specs.
 */

const BACKEND = `http://127.0.0.1:${process.env.BACKEND_PORT ?? "8091"}`;

const expected = winheapMslAvailable
  ? (JSON.parse(readFileSync(winheapExpectedPath, "utf8")) as {
      key_size: number;
      secret_hex: string;
    })
  : { key_size: 0, secret_hex: "" };

async function armOracle(page: Page): Promise<{ id: string; sha256: string }> {
  // Uploads answer 503 until oracle storage is on. 409 means an operator pinned
  // the directory through the environment, which is just as usable here.
  const enabled = await page.request.post(`${BACKEND}/api/oracles/enable`);
  expect([200, 409]).toContain(enabled.status());

  const source =
    `TARGET = bytes.fromhex("${expected.secret_hex}")\n` +
    "def verify(candidate):\n" +
    "    return candidate == TARGET\n";
  const uploaded = await page.request.post(`${BACKEND}/api/oracles/upload`, {
    multipart: {
      file: { name: "winheap_oracle.py", mimeType: "text/x-python", buffer: Buffer.from(source) },
    },
  });
  expect(uploaded.ok()).toBe(true);
  const { id, sha256 } = (await uploaded.json()) as { id: string; sha256: string };
  const armed = await page.request.post(`${BACKEND}/api/oracles/${id}/arm`, { data: { sha256 } });
  expect(armed.ok()).toBe(true);
  return { id, sha256 };
}

interface TimingProbe {
  __timingRows: string[] | null;
  /** Every label any render of the table showed, first render included. */
  __timingRowsEver: string[];
}

/**
 * Record the first-column labels of the run dashboard's "Stage timings" table
 * whenever it renders. It is only mounted while the run is live, which can be
 * shorter than one assertion poll on these small fixtures.
 */
async function recordStageTimingRows(page: Page): Promise<void> {
  await page.evaluate(() => {
    const probe = window as unknown as TimingProbe;
    probe.__timingRows = null;
    probe.__timingRowsEver = [];
    const capture = (): void => {
      for (const panel of document.querySelectorAll(".md-panel")) {
        const title = panel.firstElementChild?.textContent?.trim();
        if (title !== "Stage timings") continue;
        probe.__timingRows = Array.from(panel.querySelectorAll("tr > td:first-child"))
          .map((cell) => cell.textContent?.trim() ?? "");
        for (const label of probe.__timingRows) {
          if (!probe.__timingRowsEver.includes(label)) probe.__timingRowsEver.push(label);
        }
      }
    };
    new MutationObserver(capture).observe(document.body, { childList: true, subtree: true });
  });
}

/** Open the pipeline, pick a recipe card, add the three runs, land on Thresholds. */
async function openThresholds(page: Page, recipe: RegExp | string): Promise<void> {
  const oracle = await armOracle(page);
  await enterWorkspaceWithMsl(page, winheapMslPaths[0], { autoAnalyze: false });
  await page.locator(tab("pipeline")).first().click();
  if (typeof recipe === "string") await page.getByTestId(recipe).click();
  else await page.getByRole("button", { name: recipe }).click();

  await page.locator('textarea[placeholder*="gdb_raw.bin"]').fill(winheapMslPaths.join("\n"));
  await page.getByRole("button", { name: "Add paths" }).click();
  await expect(page.getByText(/3 dumps selected/i)).toBeVisible();

  // The run is only unblocked by an oracle that is armed under the SAME
  // sha256 the form names, so both are set, as the Oracle stage would.
  await page.evaluate(async ({ id, sha256 }) => {
    const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
    usePipelineStore.getState().updateForm({ oracleId: id, oracleSha256: sha256 });
    usePipelineStore.getState().setStage("thresholds");
  }, oracle);
  await expect(page.getByTestId("pipeline-method")).toBeVisible();
}

test.describe("Pipeline: Windows heap method", () => {
  test.skip(!winheapMslAvailable, "winheap_msl fixture missing");

  test("the automatic method says it will use the Windows heap method, and why", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, /Start blank/i);

    // A blank start leaves the method on auto. The notice is informational:
    // it names what auto will pick and never switches the method itself.
    await expect(page.getByTestId("pipeline-method-auto")).toBeChecked();
    const notice = page.getByTestId("pipeline-method-suggestion");
    await expect(notice).toBeVisible({ timeout: 15_000 });
    await expect(notice).toHaveAttribute("data-mode", "auto");
    await expect(notice).toHaveAttribute("data-method", "windows_heap");
    await expect(notice).toContainText("Automatic will use: Windows heap");
    await expect(page.getByTestId("pipeline-method-suggestion-apply")).toHaveCount(0);
    await expect(page.getByTestId("pipeline-method-auto")).toBeChecked();
    // On auto the positional-only controls stay usable.
    await expect(page.getByTestId("emit-enable")).toBeEnabled();

    // Turning on a positional-only option makes auto use positional, and says so.
    await page.getByTestId("emit-enable").check();
    await expect(notice).toHaveAttribute("data-method", "positional");
    await page.getByTestId("emit-enable").uncheck();
    await expect(notice).toHaveAttribute("data-method", "windows_heap");

    // Picking the method auto would pick leaves nothing to note.
    await page.getByTestId("pipeline-method-windows-heap").check();
    await expect(notice).toHaveCount(0);
    await expect(page.getByTestId("emit-enable")).toBeDisabled();
    await expect(page.getByTestId("nsweep-enable")).toBeDisabled();

    guards.assertClean();
  });

  test("an automatic run resolves to the Windows heap method and says so", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, /Start blank/i);
    await expect(page.getByTestId("pipeline-method-auto")).toBeChecked();

    await recordStageTimingRows(page);
    const runResponse = page.waitForResponse(
      (res) => res.request().method() === "POST" && /\/api\/pipeline\/run(\?|$)/.test(res.url()),
    );
    await page.getByRole("button", { name: /Run pipeline/i }).click();
    const response = await runResponse;
    const body = response.request().postDataJSON() as Record<string, unknown>;
    expect(body.method).toBe("auto");
    expect(body).not.toHaveProperty("reduce");
    expect(body).not.toHaveProperty("windows_heap");
    // The server resolves "auto" before the job runs and says so at submit.
    const submitted = await response.json() as Record<string, unknown>;
    expect(submitted.method_effective).toBe("windows_heap");
    expect(submitted.method_source).toBe("auto");

    await expect(page.getByRole("button", { name: /New run/i })).toBeVisible({ timeout: 90_000 });
    await expect(page.getByTestId("pipeline-hit-row")).toHaveCount(1);
    await expect(page.getByTestId("pipeline-windows-heap-funnel")).toBeVisible();
    const summary = page.getByTestId("pipeline-method-summary");
    await expect(summary).toHaveAttribute("data-method", "windows_heap");
    await expect(summary).toHaveAttribute("data-method-source", "auto");
    await expect(page.getByTestId("pipeline-method-line")).toHaveText("Method: Windows heap (picked automatically)");
    await expect(page.getByTestId("pipeline-method-reason")).toContainText("Windows process slice");

    // The method was known at submit, so the live dashboard never showed a
    // Consensus row, not even before search-reduce or done reported the method.
    const seen = await page.evaluate(() => (window as unknown as TimingProbe).__timingRowsEver);
    expect(seen).toContain("Search-reduce");
    expect(seen).not.toContain("Consensus");

    guards.assertClean();
  });

  test("a recipe run verifies the reference run's secret", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, "pipeline-recipe-windows-heap");

    await expect(page.getByTestId("pipeline-method-windows-heap")).toBeChecked();
    // The heap method is already selected, so there is nothing to suggest.
    await expect(page.getByTestId("pipeline-method-suggestion")).toHaveCount(0);
    await page.getByTestId("pipeline-windows-heap-allocator").selectOption("segment_heap");
    await page.getByTestId("pipeline-scudo-key-sizes").fill(String(expected.key_size));

    await recordStageTimingRows(page);
    const runRequest = page.waitForRequest(
      (req) => req.method() === "POST" && /\/api\/pipeline\/run(\?|$)/.test(req.url()),
    );
    await page.getByRole("button", { name: /Run pipeline/i }).click();
    const body = (await runRequest).postDataJSON() as {
      windows_heap?: { allocator: string } | null;
      scudo?: unknown;
    };
    expect(body.windows_heap).toEqual({ allocator: "segment_heap" });
    expect(body.scudo ?? null).toBeNull();

    await expect(page.getByRole("button", { name: /New run/i })).toBeVisible({ timeout: 90_000 });
    await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
    await expect(page.getByTestId("pipeline-hit-row")).toHaveCount(1);

    const funnel = page.getByTestId("pipeline-windows-heap-funnel");
    await expect(funnel).toBeVisible();
    await expect(page.getByTestId("pipeline-scudo-funnel")).toHaveCount(0);
    // The fixture's secret block lands under "dynamic_residue"; whatever the
    // verdict, it must be a kept one, and no area was left undecoded.
    await expect(
      funnel.locator('[data-verdict="dynamic_residue"]'),
    ).toHaveAttribute("data-outcome", "kept");
    await expect(funnel.getByTestId("pipeline-heap-opaque")).toHaveAttribute("data-bytes", "0");
    await expect(page.getByTestId("pipeline-scudo-totals")).toContainText("1 verified");

    // The block consensus runs inside search-reduce, so the live run dashboard
    // shows no Consensus timing row. That dashboard is replaced by Results the
    // moment the run ends, so its rows were recorded while it was on screen.
    const timingRows = await page.evaluate(() => (window as unknown as TimingProbe).__timingRows);
    expect(timingRows).toContain("Search-reduce");
    expect(timingRows).not.toContain("Consensus");
    const seen = await page.evaluate(() => (window as unknown as TimingProbe).__timingRowsEver);
    expect(seen).not.toContain("Consensus");

    guards.assertClean();
  });
});
