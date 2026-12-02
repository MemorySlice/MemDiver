import { defineConfig, devices, type PlaywrightTestConfig } from "@playwright/test";
import path from "node:path";

const BACKEND_PORT = process.env.BACKEND_PORT ?? "8091";
const FRONTEND_PORT = process.env.FRONTEND_PORT ?? "5191";

// tests/e2e/ -> repo root is two levels up.
const REPO_ROOT = path.resolve(__dirname, "..", "..");

/**
 * A MemDiver home of the suite's own.
 *
 * `core.constants.memdiver_home()` honours `XDG_DATA_HOME` (unconditionally —
 * the "on Linux" in its docstring is not what the code does), and that is the
 * only seam there is: `api/upload_dir.user_config_path()` is hardcoded to
 * `memdiver_home()/config.json`. Pointing it here keeps the e2e backend out of
 * the developer's real `~/.memdiver`, and — with the reset below — is what lets
 * `00-first-use-upload-dir.spec.ts` observe the configure-on-first-use 409 for
 * real instead of stubbing one.
 *
 * `MEMDIVER_E2E_HOME` relocates it, e.g. to a neutral `/tmp/...` directory
 * for documentation screenshots that must not show a developer's home path
 * (see specs/vol3-ui-walkthrough.spec.ts).
 *
 * The directory is STABLE rather than per-run: `memdiver_home()` also backs
 * `project.duckdb` and the session store, and re-creating those every run would
 * be a needless cost for the ~40 specs that do not care. Only the preferences
 * file is reset.
 */
const E2E_HOME = process.env.MEMDIVER_E2E_HOME || path.join(__dirname, ".memdiver-home");

/** The user preferences file — the one thing reset on every backend spawn. */
const prefsFile = (home: string) => path.join(home, "memdiver", "config.json");

/**
 * The pipeline task store. `Settings.task_root` defaults to `~/.memdiver/tasks`
 * WITHOUT consulting `XDG_DATA_HOME` (api/config.py `_default_task_root`), so
 * every e2e hunt used to land in the developer's real home. Pinned here, next
 * to the rest of the suite's home, through the `MEMDIVER_TASK_ROOT` setting.
 */
const taskRoot = (home: string) => path.join(home, "memdiver", "tasks");

/**
 * The backend's environment.
 *
 * `MEMDIVER_UPLOAD_DIR` is dropped rather than passed through: it pins
 * `Settings.upload_dir` ahead of the user config, so a developer who has one
 * exported would make the first-use state unreachable on their machine and
 * nowhere else. The e2e backend is a throwaway process; it does not inherit
 * that pin.
 */
function backendEnv(home: string): Record<string, string> {
  const env: Record<string, string | undefined> = {
    ...process.env,
    PYTHONUNBUFFERED: "1",
    XDG_DATA_HOME: home,
    MEMDIVER_TASK_ROOT: taskRoot(home),
  };
  delete env.MEMDIVER_UPLOAD_DIR;
  return env as Record<string, string>;
}

/**
 * Deleting the preferences file is part of STARTING the server, deliberately.
 *
 * `get_settings()` is `@lru_cache(maxsize=1)` and the POST handler mutates that
 * instance in place rather than clearing the cache, so a running backend can
 * never be returned to the unconfigured state — only a fresh process re-reads
 * the file. Tying the reset to the spawn makes "a freshly spawned e2e backend
 * has no upload directory" true by construction, and leaves a REUSED server
 * (`reuseExistingServer` below) alone, which is the one case the spec still has
 * to detect for itself.
 *
 * Run through `node -e` rather than `rm -f` because this repo's path contains
 * spaces, and the file name travels in the environment rather than in the
 * command string so no quoting is involved at all.
 */
const RESET_PREFS = `node -e "require('fs').rmSync(process.env.MEMDIVER_E2E_PREFS,{force:true})"`;

type WebServerEntry = Extract<PlaywrightTestConfig["webServer"], unknown[]>[number];

/** What a second config may add to the backend entry (see playwright.corpus.config.ts). */
export interface BackendExtras {
  /** A shell command run (with `&&`) before the prefs reset and the server start. */
  preCommand?: string;
  /** Extra environment on top of the backend's own. */
  env?: Record<string, string>;
  /** Start-up timeout in ms; default 120 s. */
  timeout?: number;
}

/**
 * The backend webServer entry on *port*, with *home* as its MemDiver home. Exported so a
 * second config can run the backend alone, or with a step before it (a UI build).
 */
export function backendWebServer(port: string, home: string, extra: BackendExtras = {}): WebServerEntry {
  const start = `${RESET_PREFS} && python -m memdiver.cli web --port ${port}`;
  return {
    command: extra.preCommand ? `${extra.preCommand} && ${start}` : start,
    cwd: REPO_ROOT,
    url: `http://127.0.0.1:${port}/api/notebook/status`,
    timeout: extra.timeout ?? 120_000,
    reuseExistingServer: !process.env.CI,
    stdout: "pipe",
    stderr: "pipe",
    env: { ...backendEnv(home), MEMDIVER_E2E_PREFS: prefsFile(home), ...extra.env },
  };
}

/**
 * The suite's two servers (backend, then the Vite dev server) on *ports*, with *home* as
 * the backend's MemDiver home. Exported so a second config (playwright.corpus.config.ts)
 * runs the same servers on ports and a home of its own.
 */
export function e2eWebServers(ports: { backend: string; frontend: string }, home: string): PlaywrightTestConfig["webServer"] {
  return [
    backendWebServer(ports.backend, home),
    {
      command: `npm --prefix frontend run dev -- --port ${ports.frontend} --strictPort --host 127.0.0.1`,
      cwd: REPO_ROOT,
      url: `http://127.0.0.1:${ports.frontend}`,
      timeout: 120_000,
      reuseExistingServer: !process.env.CI,
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        VITE_BACKEND_PORT: ports.backend,
      },
    },
  ];
}

export default defineConfig({
  testDir: "./specs",
  // The real-corpus suite runs for hours: only through playwright.corpus.config.ts.
  testIgnore: ["corpus/**"],
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: process.env.CI ? "list" : [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: `http://127.0.0.1:${FRONTEND_PORT}`,
    // NOT "on-first-retry": `retries` above is 0, so that setting captures a
    // trace on exactly never. A load-dependent failure that reproduces only in
    // the full suite is the case a trace is *for*, and its absence is what made
    // the unsaved-guard failure take three rounds of inference to diagnose.
    // "retain-on-failure" costs nothing on a green run.
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: e2eWebServers({ backend: BACKEND_PORT, frontend: FRONTEND_PORT }, E2E_HOME),
});
