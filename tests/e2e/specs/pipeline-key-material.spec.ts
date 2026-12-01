import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test, expect, type Page, type Request } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import { syntheticMslAvailable, syntheticMslPath } from "../fixtures/dataset";
import { enterWorkspaceWithMsl, installErrorGuards } from "../fixtures/workspace";

/**
 * The pipeline's key-material panel over an ENCRYPTED .msl cohort.
 *
 * The cohort is written per run (AES-256-GCM, key file beside it) by the same
 * generator the backend tests use, so nothing secret is committed. The spec
 * proves, in a real browser against the real backend:
 *
 * - the passphrase is a password field and never reaches browser storage;
 * - the method suggestion is asked again WITH the key material, and the
 *   keyed answer is no longer "encrypted" (every dump's tag is valid);
 * - the run request carries ``key_file`` / ``passphrase``.
 */

const BACKEND = `http://127.0.0.1:${process.env.BACKEND_PORT ?? "8091"}`;
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const PYTHON = process.env.MEMDIVER_E2E_PYTHON ?? "python";
const PASSPHRASE = "e2e-pipeline-passphrase-never-stored";
const SUGGESTION = "/api/pipeline/method-suggestion";

const WRITE_COHORT = `
import os, sys
from pathlib import Path
from tests.fixtures.generate_scudo_msl_fixtures import write_neighbour_runs
root = Path(sys.argv[1])
key = os.urandom(32)
(root / "content.key").write_bytes(key)
for p in write_neighbour_runs(root / "enc", 3, key=key, vas=True):
    print(p)
`;

interface Cohort {
  dir: string;
  dumps: string[];
  keyFile: string;
}

function writeEncryptedCohort(): Cohort {
  const dir = mkdtempSync(path.join(os.tmpdir(), "memdiver-e2e-keyed-"));
  const out = execFileSync(PYTHON, ["-c", WRITE_COHORT, dir], { cwd: REPO_ROOT, encoding: "utf8" });
  return { dir, dumps: out.trim().split("\n"), keyFile: path.join(dir, "content.key") };
}

async function armRejectingOracle(page: Page): Promise<{ id: string; sha256: string }> {
  const enabled = await page.request.post(`${BACKEND}/api/oracles/enable`);
  expect([200, 409]).toContain(enabled.status());
  const uploaded = await page.request.post(`${BACKEND}/api/oracles/upload`, {
    multipart: {
      file: {
        name: "reject_oracle.py",
        mimeType: "text/x-python",
        buffer: Buffer.from("def verify(candidate):\n    return False\n"),
      },
    },
  });
  expect(uploaded.ok()).toBe(true);
  const { id, sha256 } = (await uploaded.json()) as { id: string; sha256: string };
  const armed = await page.request.post(`${BACKEND}/api/oracles/${id}/arm`, { data: { sha256 } });
  expect(armed.ok()).toBe(true);
  return { id, sha256 };
}

function isSuggestion(request: Request, keyed: boolean): boolean {
  if (!request.url().includes(SUGGESTION) || request.method() !== "POST") return false;
  const body = request.postDataJSON() as Record<string, unknown>;
  return keyed ? Boolean(body.key_file) : !("key_file" in body) && !("passphrase" in body);
}

async function browserStorage(page: Page): Promise<string> {
  return page.evaluate(() => {
    const dump = (store: Storage) =>
      Array.from({ length: store.length }, (_, i) => {
        const key = store.key(i) ?? "";
        return `${key}=${store.getItem(key) ?? ""}`;
      }).join("\n");
    return `${dump(window.localStorage)}\n${dump(window.sessionStorage)}`;
  });
}

async function waitTerminal(page: Page, taskId: string): Promise<string> {
  let status = "";
  await expect
    .poll(async () => {
      const record = await page.request.get(`${BACKEND}/api/pipeline/runs/${taskId}`);
      status = ((await record.json()) as { status: string }).status;
      return ["succeeded", "failed", "cancelled"].includes(status);
    }, { timeout: 90_000 })
    .toBe(true);
  return status;
}

test.describe("Pipeline: key material for an encrypted cohort", () => {
  test.skip(!syntheticMslAvailable, "synthetic_msl fixture missing");

  let cohort: Cohort;
  test.beforeAll(() => {
    cohort = writeEncryptedCohort();
  });
  test.afterAll(() => {
    if (cohort) rmSync(cohort.dir, { recursive: true, force: true });
  });

  test("keyed suggestion, password field, never stored, sent with the run", async ({ page }) => {
    test.setTimeout(150_000);
    const guards = installErrorGuards(page);
    const oracle = await armRejectingOracle(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath, { autoAnalyze: false });
    await page.locator(tab("pipeline")).first().click();

    // Without key material the hint names the encryption.
    const keyless = page.waitForResponse((r) => isSuggestion(r.request(), false));
    await page.locator('textarea[placeholder*="gdb_raw.bin"]').fill(cohort.dumps.join("\n"));
    await page.getByRole("button", { name: "Add paths" }).click();
    await expect(page.getByText(/3 dumps selected/i)).toBeVisible();
    const keylessBody = (await (await keyless).json()) as { reason_code: string };
    expect(keylessBody.reason_code).toBe("method.encrypted");
    const notice = page.getByTestId("pipeline-method-suggestion");
    await expect(notice).toContainText("is encrypted");

    // The panel: a path input for the key file, a password field.
    const panel = page.getByTestId("pipeline-key-material");
    await panel.locator("summary").click();
    const passphrase = page.getByTestId("pipeline-passphrase");
    await expect(passphrase).toHaveAttribute("type", "password");
    await expect(passphrase).toHaveAttribute("autocomplete", "off");

    const keyed = page.waitForRequest((r) => isSuggestion(r, true));
    const keyedResponse = page.waitForResponse((r) => isSuggestion(r.request(), true));
    await page.getByTestId("pipeline-key-file").fill(cohort.keyFile);
    await passphrase.fill(PASSPHRASE);
    const keyedBody = (await keyed).postDataJSON() as Record<string, unknown>;
    expect(keyedBody).toMatchObject({ dump_paths: cohort.dumps, key_file: cohort.keyFile });
    const answer = (await (await keyedResponse).json()) as {
      reason_code: string;
      dumps: { tag_status: string }[];
    };
    expect(answer.reason_code).not.toBe("method.encrypted");
    expect(answer.dumps.map((d) => d.tag_status)).toEqual(["valid", "valid", "valid"]);
    expect(JSON.stringify(answer)).not.toContain(PASSPHRASE);
    await expect(notice).not.toContainText("is encrypted");

    // The run request carries the key material.
    await page.evaluate(async ({ id, sha256 }) => {
      const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
      usePipelineStore.getState().updateForm({ oracleId: id, oracleSha256: sha256 });
      usePipelineStore.getState().setStage("thresholds");
    }, oracle);
    const runRequest = page.waitForRequest((r) => r.url().endsWith("/api/pipeline/run") && r.method() === "POST");
    const runResponse = page.waitForResponse((r) => r.url().endsWith("/api/pipeline/run"));
    await page.getByRole("button", { name: /Run pipeline/i }).click();
    expect((await runRequest).postDataJSON()).toMatchObject({
      source_paths: cohort.dumps, key_file: cohort.keyFile, passphrase: PASSPHRASE,
    });
    const started = await runResponse;
    expect(started.status()).toBe(200);
    const { task_id: taskId } = (await started.json()) as { task_id: string };
    // Never end the spec while its worker still runs (it would load the next spec).
    expect(await waitTerminal(page, taskId)).toBe("succeeded");
    const record = await page.request.get(`${BACKEND}/api/pipeline/runs/${taskId}`);
    expect(await record.text()).not.toContain(PASSPHRASE);

    // Nothing of the passphrase is in browser storage, before or after a reload.
    expect(await browserStorage(page)).not.toContain(PASSPHRASE);
    await page.reload();
    await page.waitForLoadState("domcontentloaded");
    expect(await browserStorage(page)).not.toContain(PASSPHRASE);
    const afterReload = await page.evaluate(async () => {
      const { usePipelineStore } = await import("/src/stores/pipeline-store.ts" as string);
      return usePipelineStore.getState().keyInputs;
    });
    expect(afterReload).toEqual({ keyFile: "", passphrase: "", kemKeyFile: "" });

    guards.assertClean();
  });
});
