import { defineConfig } from "@playwright/test";
import path from "node:path";

import base, { backendWebServer, e2eWebServers } from "./playwright.config";

/**
 * The real-corpus suite: Volatility 3 plugins of vol3plugins/VALIDATION.md run THROUGH THE WEB UI
 * on the published (decompressed) capture corpus, each result checked against the capture's
 * ground truth by tools/check_corpus_rows.py. See specs/corpus/corpus.ts for the helpers.
 *
 *   cd tests/e2e && MEMDIVER_SECRETS_CORPUS=/path/to/corpus \
 *     npx playwright test -c playwright.corpus.config.ts [specs/corpus/03-dmcrypt.spec.ts]
 *
 * A spec skips when its corpus is not set. One `vol` run on a 4 GB image is CPU and I/O
 * heavy, so the suite runs one worker unless MEMDIVER_CORPUS_WORKERS says otherwise.
 * Ports and the MemDiver home are the suite's own, so it can run beside the normal suite.
 *
 * NO VITE DEV SERVER by default. A Vite dev client reloads the page when its HMR socket
 * drops, when a source file is edited during the run, and when the dependency optimizer
 * finds a new dependency. Each reload wipes the job in progress, and a corpus job runs for
 * 20 minutes and more. So the backend's start command first builds a production bundle
 * (scripts/build-ui.mjs) into <HOME>/ui-dist and serves it itself through
 * MEMDIVER_FRONTEND_DIST, and the browser talks to the backend port only. The build is
 * part of the start-up, hence the longer start-up timeout.
 *
 * MEMDIVER_CORPUS_UI=dev keeps the old two-server setup (backend + Vite dev server, baseURL
 * on the frontend port) for authoring specs against live source. It brings the reload trap
 * back: do not use it for a full corpus run.
 */
const BACKEND_PORT = process.env.MEMDIVER_CORPUS_API_PORT ?? process.env.CORPUS_BACKEND_PORT ?? "8097";
const FRONTEND_PORT = process.env.MEMDIVER_CORPUS_UI_PORT ?? process.env.CORPUS_FRONTEND_PORT ?? "5197";
const HOME = process.env.MEMDIVER_E2E_HOME || "/tmp/memdiver-corpus-home";
const WORKERS = Number(process.env.MEMDIVER_CORPUS_WORKERS ?? "1") || 1;
const USE_DEV_UI = process.env.MEMDIVER_CORPUS_UI === "dev";

/** Build plus backend start; the build gets this long on top of the server start. */
const BUILD_AND_START_TIMEOUT = 5 * 60_000;

/** The one backend that builds the UI into the run's home and serves it. */
function bundledUiServer() {
  return backendWebServer(BACKEND_PORT, HOME, {
    // A relative path: cwd is the repo root, and this part of the path has no spaces.
    preCommand: "node tests/e2e/scripts/build-ui.mjs",
    env: { MEMDIVER_FRONTEND_DIST: path.join(HOME, "ui-dist") },
    timeout: BUILD_AND_START_TIMEOUT,
  });
}

const UI_PORT = USE_DEV_UI ? FRONTEND_PORT : BACKEND_PORT;

export default defineConfig({
  ...base,
  testDir: "./specs/corpus",
  testIgnore: [],
  timeout: 30 * 60_000,
  expect: { timeout: 60_000 },
  workers: WORKERS,
  outputDir: path.join(HOME, "test-results"),
  reporter: [["list"], ["json", { outputFile: path.join(HOME, "corpus-report.json") }]],
  use: { ...base.use, baseURL: `http://127.0.0.1:${UI_PORT}` },
  webServer: USE_DEV_UI
    ? e2eWebServers({ backend: BACKEND_PORT, frontend: FRONTEND_PORT }, HOME)
    : [bundledUiServer()],
});
