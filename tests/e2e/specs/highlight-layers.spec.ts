/**
 * Hex highlight layers: the key-finder and YARA flows in the real browser, and
 * the B1 regression (running Analysis used to wipe every other tool's layer).
 *
 * Each producer paints ONLY its own layer (`replaceHighlightsOfKind`), and the
 * legend (HexLegend / highlight-legend.ts) lists one entry per type/kind with a
 * count. These tests read that legend and the painted cells, never the store
 * contents alone, so a layer that is kept in state but not drawn still fails.
 *
 * Dumps:
 *  - the committed synthetic MSL (YARA + the .msl VAS-view B1 case), and
 *  - a small RAW dump generated here, deterministically, holding an expanded
 *    AES-128 key schedule (the synthetic MSL yields no key hits) plus marker
 *    strings for YARA and the find box.
 *
 * B1 trap: Analysis switches the viewer to the view its offsets address
 * ("vas" on an .msl). A find-box search painted in another view is re-run on
 * that switch and repaints itself, which would MASK the bug — so on the .msl
 * every layer is painted in VAS before Analysis runs.
 */
import { test, expect, type Locator, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { tab } from "../fixtures/selectors";
import { syntheticMslAvailable, syntheticMslPath } from "../fixtures/dataset";
import { enterWorkspaceWithMsl, installErrorGuards } from "../fixtures/workspace";

const SCRATCH = process.env.FEREG1_SCRATCH ?? path.resolve(__dirname, "../test-results/highlight-layers");

const legend = {
  yara: '[data-testid="hex-legend-yara-hit"]',
  key: '[data-testid="hex-legend-key-hit"]',
  search: '[data-testid="hex-legend-type-search"]',
} as const;

/** Every legend entry, so "the analysis entry" is whatever Analysis added. */
const anyLegendEntry = "[data-highlight-id]";

const YARA_MSL_RULE = "rule r { strings: $a = { AA AA AA AA AA AA AA AA } condition: $a }";

// ---------------------------------------------------------------------------
// The generated raw dump: AES-128 schedule + markers in low-entropy filler.
// ---------------------------------------------------------------------------

const PAGE = 4096;
const DUMP_SIZE = 16 * PAGE;
/** Deliberately not 4/8-aligned: the finder's default stride is 1. */
const SCHEDULE_OFFSET = 0x5233;
const AES_KEY = Buffer.from("2b7e151628aed2a6abf7158809cf4f3c", "hex"); // FIPS-197 A.1
/** FIPS-197 A.1: the last round key of AES_KEY's schedule (sanity check of the expander). */
const AES_LAST_ROUND_KEY = "d014f9a8c9ee2589e13f0cc8b6630ca6";
const YARA_MARKER = "FEREG1-YARA-MARKER";
const YARA_MARKER_OFFSETS = [0x1100, 0x2a40, 0x9010];
const SEARCH_MARKER = "FEREG1SEARCHNEEDLE";
const SEARCH_MARKER_OFFSETS = [0x1400, 0xb200];
const YARA_RAW_RULE = `rule fereg1 { strings: $m = "${YARA_MARKER}" condition: $m }`;

function aesSbox(): Uint8Array {
  const sbox = new Uint8Array(256);
  const rotl = (x: number, s: number) => ((x << s) | (x >> (8 - s))) & 0xff;
  let p = 1;
  let q = 1;
  do {
    p = (p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= (q << 1) & 0xff;
    q ^= (q << 2) & 0xff;
    q ^= (q << 4) & 0xff;
    if (q & 0x80) q ^= 0x09;
    sbox[p] = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4) ^ 0x63;
  } while (p !== 1);
  sbox[0] = 0x63;
  return sbox;
}

/** The 176-byte FIPS-197 forward schedule of an AES-128 key, natural byte order. */
function expandAes128(key: Buffer): Buffer {
  const sbox = aesSbox();
  const rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
  const w = Buffer.alloc(176);
  key.copy(w, 0);
  for (let i = 4; i < 44; i++) {
    const t = [...w.subarray(4 * (i - 1), 4 * i)];
    if (i % 4 === 0) {
      const rot = [t[1], t[2], t[3], t[0]].map((b) => sbox[b]);
      rot[0] ^= rcon[i / 4 - 1];
      t.splice(0, 4, ...rot);
    }
    for (let b = 0; b < 4; b++) w[4 * i + b] = w[4 * (i - 4) + b] ^ t[b];
  }
  return w;
}

/** Write the dump (same bytes every run) and return its path. */
function generateKeyScheduleDump(): string {
  const schedule = expandAes128(AES_KEY);
  if (schedule.subarray(160).toString("hex") !== AES_LAST_ROUND_KEY) {
    throw new Error("AES-128 expander does not reproduce FIPS-197 A.1");
  }
  const blob = Buffer.alloc(DUMP_SIZE);
  // Low-entropy filler: ASCII on even pages, zeros on odd ones.
  for (let page = 0; page < DUMP_SIZE / PAGE; page += 2) {
    blob.write("heap node data next prev size free used ".repeat(103).slice(0, PAGE), page * PAGE, "latin1");
  }
  schedule.copy(blob, SCHEDULE_OFFSET);
  for (const off of YARA_MARKER_OFFSETS) blob.write(YARA_MARKER, off, "latin1");
  for (const off of SEARCH_MARKER_OFFSETS) blob.write(SEARCH_MARKER, off, "latin1");

  const dir = path.join(os.tmpdir(), "memdiver-e2e-highlight-layers");
  mkdirSync(dir, { recursive: true });
  const dumpPath = path.join(dir, "aes128_schedule.bin");
  writeFileSync(dumpPath, blob);
  return dumpPath;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** The "(N)" count a legend entry shows. */
async function legendCount(entry: Locator): Promise<number> {
  const text = (await entry.textContent()) ?? "";
  const m = text.match(/\((\d+)\)\s*$/);
  if (!m) throw new Error(`legend entry without a count: ${JSON.stringify(text)}`);
  return Number(m[1]);
}

async function expectLegendCountPositive(page: Page, selector: string): Promise<number> {
  const entry = page.locator(selector);
  await expect(entry).toBeVisible({ timeout: 30_000 });
  await expect.poll(() => legendCount(entry)).toBeGreaterThan(0);
  return legendCount(entry);
}

/** Every legend entry as id -> count. */
async function legendSnapshot(page: Page): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const entry of await page.locator(anyLegendEntry).all()) {
    const id = await entry.getAttribute("data-highlight-id");
    if (id) out[id] = await legendCount(entry);
  }
  return out;
}

async function showVas(page: Page): Promise<void> {
  await page.getByRole("tab", { name: "Memory (VAS)" }).click();
  await expect(page.getByRole("tab", { name: "Memory (VAS)" })).toHaveAttribute("aria-selected", "true");
}

async function runYara(page: Page, rule: string): Promise<void> {
  await page.locator(tab("yara")).first().click();
  await expect(page.getByTestId("yara-panel")).toBeVisible();
  await page.getByTestId("yara-panel").getByTestId("editor-textarea").fill(rule);
  await page.getByTestId("yara-run").click();
  await expect(page.getByTestId("yara-summary")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("yara-row").first()).toBeVisible();
}

async function runKeyFinders(page: Page): Promise<void> {
  await page.locator(tab("keyfinders")).first().click();
  await expect(page.getByTestId("keyfinders-panel")).toBeVisible();
  await expect(page.getByTestId("keyfinders-run")).toBeEnabled({ timeout: 15_000 });
  await page.getByTestId("keyfinders-run").click();
  await expect(page.getByTestId("keyfinders-summary")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("keyfinders-row").first()).toBeVisible();
}

async function runFindBox(page: Page, format: string, needle: string): Promise<void> {
  await page.getByTestId("hex-search-format").selectOption(format);
  await page.getByTestId("hex-search-pattern").fill(needle);
  await page.getByTestId("hex-search-find").click();
  await expect(page.getByTestId("hex-search-hits")).toBeVisible({ timeout: 30_000 });
}

/** Run Analysis (file mode) with "User Regex" off, so its hits never share the find box's `search` type. */
async function runAnalysis(page: Page): Promise<void> {
  await page.locator(tab("analysis")).first().click();
  const userRegex = page.getByRole("checkbox", { name: "User Regex" });
  await expect(userRegex).toBeVisible({ timeout: 15_000 });
  if (await userRegex.isChecked()) await userRegex.uncheck();
  await page.getByRole("button", { name: "Run Analysis" }).click();
  // "Running..." may be too brief to observe on a tiny dump; its end is what matters.
  await page.getByRole("button", { name: "Running..." }).waitFor({ timeout: 5_000 }).catch(() => undefined);
  // On completion the bottom panel flips to Results; either way the run is over.
  await expect(page.getByRole("heading", { name: "Results Summary" })
    .or(page.getByRole("button", { name: "Run Analysis" })).first()).toBeVisible({ timeout: 120_000 });
}

/** Selection [lo, hi] (inclusive) from the DEV store hook, or null. */
async function selectionRange(page: Page): Promise<[number, number] | null> {
  return page.evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const sel = (window as any).__useHexStore?.getState().selection;
    if (!sel) return null;
    return [Math.min(sel.anchor, sel.active), Math.max(sel.anchor, sel.active)] as [number, number];
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test.beforeAll(() => {
  mkdirSync(SCRATCH, { recursive: true });
});

test.describe("hex highlight layers: YARA on the synthetic MSL", () => {
  test.skip(!syntheticMslAvailable, "synthetic MSL fixture missing");

  test("YARA hits paint their own legend entry and cells; a hit row selects its bytes", async ({ page }) => {
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath);
    await showVas(page);

    await runYara(page, YARA_MSL_RULE);
    await expectLegendCountPositive(page, legend.yara);

    // Jump to the first hit: the matched bytes are painted AND selected.
    await page.getByTestId("yara-row").first().click();
    await expect(page.locator(".hex-byte.highlight-kind-5").first()).toBeVisible({ timeout: 15_000 });
    await expect.poll(() => selectionRange(page)).not.toBeNull();
    const [lo, hi] = (await selectionRange(page))!;
    expect(hi - lo + 1, "selection spans the 8-byte match").toBe(8);
    await expect(page.locator(".hex-byte.selected")).toHaveCount(8);

    guards.assertClean();
  });
});

test.describe("hex highlight layers: key finders on a generated AES-128 dump", () => {
  let dumpPath: string;
  test.beforeAll(() => {
    dumpPath = generateKeyScheduleDump();
  });

  test("the AES schedule is found and painted as a key hit", async ({ page }) => {
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, dumpPath);

    await runKeyFinders(page);
    await expectLegendCountPositive(page, legend.key);
    await expect(page.getByTestId("keyfinders-key").first()).toContainText(AES_KEY.toString("hex").slice(0, 16)); // the cell abbreviates the key

    // Click the finder cell: the row's centre is its Copy button.
    await page.getByTestId("keyfinders-row").first().locator("td").first().click();
    await expect(page.locator(".hex-byte.highlight-kind-1").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.locator(`.hex-byte[data-offset="${SCHEDULE_OFFSET}"]`)).toHaveClass(/highlight-kind-1/);

    guards.assertClean();
  });

  test("B1: Analysis keeps the key-hit, YARA and search layers (raw dump)", async ({ page }) => {
    test.setTimeout(180_000);
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, dumpPath);

    await runKeyFinders(page);
    await runYara(page, YARA_RAW_RULE);
    await runFindBox(page, "text", SEARCH_MARKER);
    const keyBefore = await expectLegendCountPositive(page, legend.key);
    const yaraBefore = await expectLegendCountPositive(page, legend.yara);
    const searchBefore = await expectLegendCountPositive(page, legend.search);
    expect(yaraBefore).toBe(YARA_MARKER_OFFSETS.length);
    expect(searchBefore).toBe(SEARCH_MARKER_OFFSETS.length);
    const before = await legendSnapshot(page);

    await runAnalysis(page);

    // Analysis adds its own entry (the high-entropy schedule at the least)...
    await expect.poll(async () => Object.keys(await legendSnapshot(page)).length, { timeout: 30_000 })
      .toBeGreaterThan(Object.keys(before).length);
    // ...and every other tool's entry is still there, count unchanged.
    expect(await legendCount(page.locator(legend.key))).toBe(keyBefore);
    expect(await legendCount(page.locator(legend.yara))).toBe(yaraBefore);
    expect(await legendCount(page.locator(legend.search))).toBe(searchBefore);

    guards.assertClean();
  });
});

test.describe("hex highlight layers: B1 on an .msl in the VAS view", () => {
  test.skip(!syntheticMslAvailable, "synthetic MSL fixture missing");

  test("Analysis keeps the YARA and search layers painted in the view it switches to", async ({ page }) => {
    test.setTimeout(180_000);
    const guards = installErrorGuards(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath);
    // Paint everything in VAS: Analysis puts an .msl in VAS, and a search painted
    // in Raw would be re-run on that switch, hiding the wipe.
    await showVas(page);

    await runYara(page, YARA_MSL_RULE);
    await runFindBox(page, "hex", "AAAAAAAAAAAAAAAA");
    const yaraBefore = await expectLegendCountPositive(page, legend.yara);
    const searchBefore = await expectLegendCountPositive(page, legend.search);
    const before = await legendSnapshot(page);

    // Count find-box requests from here on: a re-run would repaint the search layer.
    let searchRequests = 0;
    page.on("request", (r) => { if (r.url().includes("/api/inspect/byte-search")) searchRequests += 1; });

    await runAnalysis(page);
    await expect(page.getByRole("tab", { name: "Memory (VAS)" })).toHaveAttribute("aria-selected", "true");

    await expect.poll(async () => Object.keys(await legendSnapshot(page)).length, { timeout: 30_000 })
      .toBeGreaterThan(Object.keys(before).length);
    expect(await legendCount(page.locator(legend.yara))).toBe(yaraBefore);
    expect(await legendCount(page.locator(legend.search))).toBe(searchBefore);
    expect(searchRequests, "the find box must not have re-run (that would mask B1)").toBe(0);

    const after = await legendSnapshot(page);
    test.info().annotations.push({ type: "legend", description: JSON.stringify({ before, after }) });

    const hexArea = page.locator(".hex-bytes").first().locator("xpath=ancestor::*[contains(@class,'flex-col')][1]");
    const target = (await hexArea.count()) > 0 ? hexArea : page.locator("body");
    await target.screenshot({ path: path.join(SCRATCH, "b1-after-playwright.png") });

    guards.assertClean();
  });
});
