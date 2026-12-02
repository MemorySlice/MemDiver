# Documentation screenshots

The Chromium specs capture the current MemDiver UI. The README and Sphinx
pages read the PNGs in `docs/_static/screenshots/`. Use the same checkout for
the frontend, backend, and screenshot tests.

## Refresh the workspace and README images

Install the frontend dependencies, the Python web extras and Pillow, and
Chromium for Playwright. Run from the repository root with the Python
environment active. Use an isolated MemDiver home and stage the example
dataset under a neutral path.

```bash
export MEMDIVER_E2E_HOME=/tmp/memdiver-screenshots/workspace-home
export MEMDIVER_DATASET=/tmp/memdiver-screenshots/dataset
export MEMDIVER_SCREENSHOT_DIR=/tmp/memdiver-screenshots/review

npx playwright test -c tests/e2e/playwright.config.ts readme-screenshots.spec.ts
python scripts/stitch_triptych.py
```

The dataset needs `gocryptfs/dataset_gocryptfs/run_0001/memslicer.msl`.
The pipeline dashboard screenshots replay the checked-in fixtures, while
the workspace and analysis screenshots exercise the running app.
To refresh a single screenshot, pass `-g` with its slug.

## Refresh the full-memory-image walkthrough

Stage the Ubuntu 24.04 v2b LiME capture and its matching ISF in one directory.
For Windows, use the redacted Windows 10 raw capture with the matching ISF
under `symbols/windows/ntkrnlmp.pdb/`. Both inputs must be readable by the
local backend.

```bash
export MEMDIVER_E2E_HOME=/tmp/memdiver-screenshots/image-home
export MEMDIVER_SECRETS_CORPUS=/tmp/memdiver-screenshots/linux
export MEMDIVER_WIN_CORPUS=/tmp/memdiver-screenshots/windows
export MEMDIVER_CAPTURE_IMAGE_SHOTS=1

npx playwright test -c tests/e2e/playwright.config.ts \
  vol3-exec-view.spec.ts vol3-windows-navigation.spec.ts \
  -g 'opens the captured kernel banner|Windows process and plugin rows'
```

The specs check the banner, PID scope, and address navigation before saving
the related screenshots. They use the full capture and run the stock process
listing plugins.

## Review and publish

Check each PNG against its caption. Reject loading placeholders, error states,
personal paths, or private capture data. Use a neutral scratch directory in
the file browser and the wizard. Copy reviewed PNGs from
`MEMDIVER_SCREENSHOT_DIR` to `docs/_static/screenshots/` and run the Sphinx build.

The Python driver `capture.py`, its `captions.json`, and the fixture utilities
belong to the older 11-image harness. Use the Chromium specs above for the
current published screenshots.
