/**
 * Build the web UI into a directory of the run's own, for the backend to serve.
 *
 * The real-corpus suite (playwright.corpus.config.ts) runs jobs of 20 minutes and more.
 * Against the Vite dev server, any dropped HMR socket, edited source file or dependency
 * re-optimisation reloads the page and wipes the job in progress. A production bundle
 * served by the backend never reloads by itself.
 *
 * The output directory comes from MEMDIVER_FRONTEND_DIST (the same variable the backend
 * reads, see api/frontend_build.py) and not from the command line, because the repo path
 * contains spaces. No `tsc -b` here: CI type-checks the frontend.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";

const FRONTEND_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "frontend");

function requiredOutDir() {
  const outDir = process.env.MEMDIVER_FRONTEND_DIST;
  if (!outDir) {
    console.error("build-ui: MEMDIVER_FRONTEND_DIST is not set; it names the directory to build the UI into.");
    process.exit(2);
  }
  return path.resolve(outDir);
}

const outDir = requiredOutDir();
const started = Date.now();
await build({
  root: FRONTEND_ROOT,
  configFile: path.join(FRONTEND_ROOT, "vite.config.ts"),
  logLevel: "warn",
  build: { outDir, emptyOutDir: true },
});
console.log(`build-ui: built ${outDir} in ${((Date.now() - started) / 1000).toFixed(1)} s`);
