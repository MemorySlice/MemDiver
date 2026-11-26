#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Check for Playwright in the root workspace. Install dependencies there
# so the E2E workspace can use the shared packages.
if [ ! -d "$REPO_ROOT/node_modules/@playwright/test" ]; then
  npm --prefix "$REPO_ROOT" install
  "$REPO_ROOT/node_modules/.bin/playwright" install chromium
fi

# Run from the E2E workspace so Playwright finds its config.
cd "$REPO_ROOT/tests/e2e"
exec npx playwright test "$@"
