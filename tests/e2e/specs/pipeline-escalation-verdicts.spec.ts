import { mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test, expect, type Page } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import {
  escalationDumpPaths,
  escalationFixtureAvailable,
  escalationOraclePath,
  type EscalationCase,
} from "../fixtures/dataset";
import { enterWorkspaceWithMsl, installErrorGuards } from "../fixtures/workspace";

/**
 * The four escalation verdicts, the proven-template refusal and their reload
 * persistence, through the real wizard, a real worker and a real oracle.
 *
 * Every case opts into escalation and makes brute-force miss, so the run's
 * verdict is the escalation's. How each fixture produces its verdict is in
 * tests/_escalation_verdict_fixtures.py; tests/test_pipeline_escalation_verdicts.py
 * proves the same verdicts from the same bytes without the UI. The oracle upload
 * itself has its own specs, so it goes through the API here (as in
 * pipeline-scudo.spec.ts).
 *
 * Set MEMDIVER_E2E_SHOTS to a directory to also save one screenshot per case.
 */

const BACKEND = `http://127.0.0.1:${process.env.BACKEND_PORT ?? "8091"}`;
const SHOTS = process.env.MEMDIVER_E2E_SHOTS;
const NOT_FORMAT = "pipeline.emit.proven_needs_format_oracle";

/** The reduce floor each case's brute-force runs at (mirrors the Python cases). */
const MIN_VARIANCE: Record<EscalationCase, number> = {
  recovered: 20000,
  floor_too_high: 3000,
  absent: 3000,
  inconclusive: 20000,
};

const VERDICTS: Array<{ name: EscalationCase; verdict: string; label: string }> = [
  { name: "recovered", verdict: "RECOVERED", label: "Recovered" },
  { name: "floor_too_high", verdict: "FLOOR_WAS_TOO_HIGH", label: "Floor too high" },
  { name: "absent", verdict: "ABSENT", label: "Absent" },
  { name: "inconclusive", verdict: "INCONCLUSIVE", label: "Inconclusive" },
];

async function armOracle(page: Page, name: EscalationCase): Promise<{ id: string; sha256: string }> {
  // 409: an operator pinned the oracle directory, just as usable here.
  const enabled = await page.request.post(`${BACKEND}/api/oracles/enable`);
  expect([200, 409]).toContain(enabled.status());
  const uploaded = await page.request.post(`${BACKEND}/api/oracles/upload`, {
    multipart: {
      file: {
        name: `escalation_${name}.py`,
        mimeType: "text/x-python",
        buffer: readFileSync(escalationOraclePath(name)),
      },
    },
  });
  expect(uploaded.ok()).toBe(true);
  const { id, sha256 } = (await uploaded.json()) as { id: string; sha256: string };
  const armed = await page.request.post(`${BACKEND}/api/oracles/${id}/arm`, { data: { sha256 } });
  expect(armed.ok()).toBe(true);
  return { id, sha256 };
}

/** Open the Thresholds stage with the case's dumps, oracle and reduce floor. */
async function openThresholds(page: Page, name: EscalationCase): Promise<void> {
  const oracle = await armOracle(page, name);
  const dumps = escalationDumpPaths(name);
  await enterWorkspaceWithMsl(page, dumps[0], { autoAnalyze: false });
  await page.locator(tab("pipeline")).first().click();
  await page.evaluate(
    async ({ dumps, oracle, minVariance }) => {
      const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
      const store = usePipelineStore.getState();
      store.resetRun();
      store.updateForm({
        sourcePaths: dumps,
        oracleId: oracle.id,
        oracleSha256: oracle.sha256,
        reduce: {
          ...store.form.reduce,
          // The floor must be a CUTOFF for escalation to mean anything: the
          // form's default "variance" order ranks every candidate instead, so
          // brute force finds the key and escalation never runs. "offset" is
          // also what the Python cases this spec mirrors use (the API default).
          order: "offset",
          min_variance: minVariance,
          entropy_window: 16,
          entropy_threshold: 3.5,
          min_region: 8,
          alignment: 8,
          block_size: 16,
        },
        bruteForce: { ...store.form.bruteForce, key_sizes: [32], stride: 8, jobs: 1 },
        nsweep: null,
        emit: null,
      });
      store.setStage("thresholds");
    },
    { dumps, oracle, minVariance: MIN_VARIANCE[name] },
  );
  await expect(page.getByTestId("escalate-enable")).toBeVisible();
}

async function chooseProvenTemplate(page: Page): Promise<void> {
  await page.getByTestId("emit-enable").check();
  await page.getByTestId("emit-template").selectOption("proven");
}

async function runAndWait(page: Page): Promise<void> {
  await page.getByRole("button", { name: /Run pipeline/i }).click();
  await expect(page.getByRole("button", { name: /New run/i })).toBeVisible({ timeout: 90_000 });
  await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
}

async function shoot(page: Page, file: string): Promise<void> {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  // Tall enough that the verdict and the refusal below it both fit.
  await page.setViewportSize({ width: 1280, height: 1300 });
  await page.screenshot({ path: path.join(SHOTS, file) });
}

test.describe("Pipeline: escalation verdicts", () => {
  test.skip(!escalationFixtureAvailable, "escalation fixture missing (run its generate.py)");

  for (const { name, verdict, label } of VERDICTS) {
    test(`a real run renders the ${label} verdict`, async ({ page }) => {
      test.setTimeout(120_000);
      const guards = installErrorGuards(page);
      await openThresholds(page, name);
      await page.getByTestId("escalate-enable").check();
      await runAndWait(page);

      const panel = page.getByTestId("pipeline-escalation");
      await expect(panel).toHaveAttribute("data-verdict", verdict);
      await expect(page.getByTestId("pipeline-escalation-label")).toHaveText(label);
      await expect(page.getByTestId("pipeline-emit-refusal")).toHaveCount(0);
      await shoot(page, `verdict-${name}.png`);
      guards.assertClean();
    });
  }

  test("proven template with a script oracle is refused even without a hit", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, "absent");
    await chooseProvenTemplate(page);
    await runAndWait(page);

    await expect(page.getByTestId("pipeline-emit-refusal")).toHaveAttribute("data-code", NOT_FORMAT);
    // Escalation was not asked for, so there is no verdict to show.
    await expect(page.getByTestId("pipeline-escalation")).toHaveCount(0);
    await shoot(page, "refusal-without-hit.png");
    guards.assertClean();
  });

  test("the verdict and the refusal survive a reload, from the task record alone", async ({ page }) => {
    test.setTimeout(150_000);
    await openThresholds(page, "absent");
    await page.getByTestId("escalate-enable").check();
    await chooseProvenTemplate(page);
    await runAndWait(page);
    await expect(page.getByTestId("pipeline-escalation")).toHaveAttribute("data-verdict", "ABSENT");

    const taskId = await page.evaluate(async () => {
      const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
      return usePipelineStore.getState().taskId as string;
    });
    const record = await (await page.request.get(`${BACKEND}/api/pipeline/runs/${taskId}`)).json();
    expect(record.run_summary.escalation.verdict).toBe("ABSENT");
    expect(record.run_summary.emit.refusal.code).toBe(NOT_FORMAT);
    expect(JSON.stringify(record.run_summary)).not.toContain("key_hex");

    // Cut the progress socket AND its HTTP backfill so the replayed live
    // ``done`` event cannot repaint the verdict: only the persisted record can.
    await page.routeWebSocket(/\/ws\/tasks\//, (ws) => ws.close());
    await page.route(/\/api\/tasks\/[^/]+\/events/, (route) =>
      route.fulfill({ json: { task_id: taskId, events: [] } }),
    );
    await page.reload();
    // The workspace is not restored by a reload; the pipeline store (its
    // persisted taskId) is. Re-open the dump and the panel refetches the record.
    await enterWorkspaceWithMsl(page, escalationDumpPaths("absent")[0], { autoAnalyze: false });
    await page.locator(tab("pipeline")).first().click();

    await expect(page.getByTestId("pipeline-escalation")).toHaveAttribute(
      "data-verdict",
      "ABSENT",
      { timeout: 20_000 },
    );
    await expect(page.getByTestId("pipeline-escalation-label")).toHaveText("Absent");
    await expect(page.getByTestId("pipeline-emit-refusal")).toHaveAttribute("data-code", NOT_FORMAT);
    await shoot(page, "after-reload.png");
  });
});
