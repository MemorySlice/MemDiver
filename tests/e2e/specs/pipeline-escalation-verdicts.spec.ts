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

/**
 * The reduce floor each case's brute-force runs at (mirrors the Python cases).
 * ``null`` = the N-derived default (``auto_n``), which a case below uses to
 * keep a Recovered run reachable without an explicit floor.
 */
const MIN_VARIANCE: Record<EscalationCase, number> = {
  recovered: 20000,
  floor_too_high: 3000,
  absent: 3000,
  inconclusive: 20000,
};

/**
 * The verdict a PIPELINE run of each case ends with -- the
 * ``PIPELINE_VERDICT`` map of tests/test_pipeline_escalation_verdicts.py.
 * Escalation compares a hit against the floor brute force actually used, and
 * the ``recovered`` fixture pins an explicit 20000 floor to make brute force
 * miss, so its key (variance 4096) lies below that floor and the run
 * truthfully ends FLOOR_WAS_TOO_HIGH. Recovered without an explicit floor is
 * the separate test below.
 */
const VERDICTS: Array<{ name: EscalationCase; verdict: string; label: string }> = [
  { name: "recovered", verdict: "FLOOR_WAS_TOO_HIGH", label: "Floor too high" },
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
async function openThresholds(
  page: Page, name: EscalationCase, minVariance: number | null = MIN_VARIANCE[name],
): Promise<void> {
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
          // The floor must be a CUTOFF for escalation to mean anything, as in
          // the Python cases this spec mirrors; "variance" order would force
          // it to 0, so brute force finds the key and escalation never runs.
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
    { dumps, oracle, minVariance },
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
    test(`a real run of the ${name} fixture renders the ${label} verdict`, async ({ page }) => {
      test.setTimeout(120_000);
      const guards = installErrorGuards(page);
      await openThresholds(page, name);
      await page.getByTestId("escalate-enable").check();
      await runAndWait(page);

      const panel = page.getByTestId("pipeline-escalation");
      await expect(panel).toHaveAttribute("data-verdict", verdict);
      await expect(page.getByTestId("pipeline-escalation-label")).toHaveText(label);
      // The run's single verdict (live ``summary.run_verdict``) agrees.
      await expect(page.getByTestId("pipeline-run-verdict")).toHaveAttribute("data-verdict", verdict);
      // ...and names the floor brute force actually ran at.
      await expect(page.getByTestId("pipeline-run-floor")).toHaveAttribute("data-floor", String(MIN_VARIANCE[name]));
      await expect(page.getByTestId("pipeline-run-floor")).toHaveAttribute("data-floor-source", "explicit");
      if (name === "inconclusive") {
        // The fixture's oracle accepts decoys: refused before the sweep.
        await expect(page.getByTestId("pipeline-oracle-refusal")).toBeVisible();
      } else {
        await expect(page.getByTestId("pipeline-oracle-refusal")).toHaveCount(0);
        await expect(page.getByTestId("pipeline-emit-refusal")).toHaveCount(0);
      }
      await shoot(page, `verdict-${name}.png`);
      guards.assertClean();
    });
  }

  test("without an explicit floor the recovered dumps end Recovered at the N-derived floor", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, "recovered", null);
    await expect(page.getByTestId("reduce-min-variance")).toHaveValue("");
    await runAndWait(page);

    await expect(page.getByTestId("pipeline-run-verdict")).toHaveAttribute("data-verdict", "RECOVERED");
    await expect(page.getByTestId("pipeline-run-floor")).toHaveAttribute("data-floor-source", "auto_n");
    guards.assertClean();
  });

  test("a key only escalation found previews its signature and refines like any hit", async ({ page }) => {
    test.setTimeout(150_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, "floor_too_high");
    await page.getByTestId("escalate-enable").check();
    await runAndWait(page);

    // Brute force missed at this floor, so the selected (first) row is escalated.
    await expect(page.getByTestId("pipeline-hit-escalated").first()).toBeVisible();
    await expect(page.getByTestId("pipeline-finding-preview")).toHaveAttribute("data-state", "ready", { timeout: 20_000 });

    const { taskId, offset, size } = await page.evaluate(async () => {
      const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
      const state = usePipelineStore.getState();
      const hit = state.hits[0];
      return { taskId: state.taskId as string, offset: hit.offset as number, size: hit.size as number };
    });
    const preview = await page.request.get(
      `${BACKEND}/api/pipeline/runs/${taskId}/signature-preview?offset=${offset}&length=${size}&threshold=2000`);
    expect(preview.status()).toBe(200);
    const refine = await page.request.post(`${BACKEND}/api/pipeline/runs/${taskId}/refine`, {
      data: { additional_paths: [escalationDumpPaths("floor_too_high")[0]] },
    });
    expect(refine.status()).toBe(200);
    const refined = (await refine.json()) as { hit_neighborhoods: { offset: number }[] };
    expect(refined.hit_neighborhoods.map((nb) => nb.offset)).toContain(offset);
    guards.assertClean();
  });

  test("proven template with a script oracle is refused even without a hit", async ({ page }) => {
    test.setTimeout(120_000);
    const guards = installErrorGuards(page);
    await openThresholds(page, "absent");
    // Escalation is on by default now; this case is about the refusal alone.
    await page.getByTestId("escalate-enable").uncheck();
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
    expect(record.run_summary.run_verdict.verdict).toBe("ABSENT");
    expect(record.run_summary.escalation.brute_force_floor).toBe(MIN_VARIANCE.absent);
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
    // The run verdict is persisted too, so it repaints without the live ``done``.
    await expect(page.getByTestId("pipeline-run-verdict")).toHaveAttribute("data-verdict", "ABSENT");
    await shoot(page, "after-reload.png");
  });
});
