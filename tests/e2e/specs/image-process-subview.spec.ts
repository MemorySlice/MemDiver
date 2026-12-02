import { test, expect, type Page } from "@playwright/test";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { disableFtueViaStorage, dismissFtueIfPresent } from "../fixtures/workspace";

/**
 * A process opened from a full memory image stays INSIDE the image session:
 * image › Kernel view › PID 9945 gocryptfs, the image tools stay on the rail, the
 * detail panel translates the cursor VA to a physical address and image offset,
 * "Open physical view here" lands in the physical view, and the breadcrumb leads back.
 *
 * Needs the v2b capture and its ISF (`MEMDIVER_SECRETS_CORPUS`).
 */
const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
const STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic";
const IMAGE = path.join(CORPUS, `${STEM}.lime`);
const ISF = path.join(CORPUS, `${STEM}.isf.json`);
const GOCRYPTFS_PID = 9945;
const SHOTS = process.env.SUBVIEW_SHOT_DIR ?? "";

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, name) });
}

async function openKernelView(page: Page) {
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(IMAGE);
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("/path/to/kernel.json.xz").fill(ISF);
  await page.getByRole("button", { name: "Find or build profile" }).click();
  await expect(page.getByTestId("probe-profile")).toHaveText(/^Found /, { timeout: 300_000 });
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("optional, default ~/.memdiver/cases/<name>").fill(`subview-${Date.now()}`);
  await page.getByRole("button", { name: /^Open kernel view$/ }).click();
  await expect(page.getByTestId("image-panel")).toBeVisible({ timeout: 180_000 });
  await dismissFtueIfPresent(page);
  await expect(page.getByTestId("breadcrumb-kernel")).toHaveAttribute("aria-current", "page", { timeout: 120_000 });
}

async function openGocryptfs(page: Page) {
  await page.getByTestId("tab-processes").click();
  await page.getByRole("searchbox", { name: "Filter by pid or name" }).fill(String(GOCRYPTFS_PID));
  await page.getByRole("button", { name: `Open process view ${GOCRYPTFS_PID}`, exact: true })
    .click({ timeout: 120_000 });
  await expect(page.getByTestId("breadcrumb-process")).toHaveText(`PID ${GOCRYPTFS_PID} gocryptfs`, { timeout: 120_000 });
}

/** Bytes the hex view reads at a packed ("vas") offset, through the same backend route. */
async function hexBytes(page: Page, dumpPath: string, offset: number, length: number): Promise<number[]> {
  const response = await page.request.get("/api/inspect/hex-raw", {
    params: { dump_path: dumpPath, offset, length, view: "vas" } });
  expect(response.ok()).toBe(true);
  const { bytes } = await response.json() as { bytes: string };
  return [...Buffer.from(bytes, "base64")];
}

/**
 * Put the hex cursor on the first captured byte of the process (the default Memory (VAS) view).
 * A freshly opened view renders a "··" placeholder in its last view mode until its views are
 * known; the switch to Memory (VAS) then clears the cursor. Click only a loaded VAS byte.
 */
async function placeCursor(page: Page) {
  await expect(page.getByRole("tab", { name: "Memory (VAS)" })).toHaveAttribute("aria-selected", "true",
    { timeout: 60_000 });
  await page.locator(".hex-byte:not(.hex-loading)").first().click({ timeout: 60_000 });
}

test.describe("process sub-view inside a memory image", () => {
  test.skip(!CORPUS || !existsSync(IMAGE) || !existsSync(ISF),
    "set MEMDIVER_SECRETS_CORPUS to the published corpus (v2b .lime + .isf.json)");
  test.setTimeout(600_000);

  test("kernel view → gocryptfs → physical view at its PA → back to the kernel view", async ({ page }) => {
    await openKernelView(page);
    await openGocryptfs(page);

    // Still the image session: image tools on the rail, breadcrumb instead of the dump bar.
    for (const tab of ["tab-image", "tab-processes", "tab-vol3", "tab-isf", "tab-format"]) {
      await expect(page.getByTestId(tab)).toBeVisible();
    }
    await expect(page.getByTestId("main-area-dump-bar")).toHaveCount(0);
    await expect(page.getByTestId("image-breadcrumb")).toContainText(`${STEM}.lime›Kernel view›PID ${GOCRYPTFS_PID}`);
    await expect(page.getByTestId("tab-processes")).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByTestId("open-process-views")).toContainText(`PID ${GOCRYPTFS_PID} gocryptfs`);

    // The detail section translates the cursor: VA → PA → image offset.
    const translateAnswer = page.waitForResponse((response) => response.url().includes("/api/image/translate?"),
      { timeout: 60_000 });
    await placeCursor(page);
    const translateResponse = await translateAnswer;
    // W1: the client sends the hex view's own coordinate; the server answers with the VA.
    expect(new URL(translateResponse.url()).searchParams.get("coordinate")).toBe("vas");
    const translated = await translateResponse.json() as { view_path: string; va: string; offset: number };
    const section = page.getByRole("region", { name: "Process in image" });
    await expect(section.getByTestId("translate-pa")).toHaveText(/^0x[0-9a-f]+$/, { timeout: 60_000 });
    await expect(section.getByTestId("translate-image-offset")).toHaveText(/^0x[0-9a-f]+$/);
    await expect(section.getByTestId("translate-state")).toHaveText("Present and in the image");
    const pa = (await section.getByTestId("translate-pa").textContent()) ?? "";
    await shot(page, "subview-breadcrumb-detail.png");

    // Open physical view here: the physical view, focused on that physical address.
    const hexTarget = page.waitForResponse((response) => response.url().endsWith("/api/image/ram-map/hex-target"));
    await section.getByRole("button", { name: "Open physical view here" }).click();
    const target = await (await hexTarget).json() as { view_path: string; offset: number; length: number };
    expect(target.view_path).toMatch(/physical-[0-9a-f]+\.mdview$/);
    await expect(page.getByTestId("breadcrumb-physical")).toHaveAttribute("aria-current", "page", { timeout: 60_000 });
    await expect(page.locator(".hex-byte.selected").first()).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId("process-in-image")).toHaveCount(0);
    // The physical view stays in the image context: the profiled kernel view keeps Processes / vol3.
    for (const tab of ["tab-image", "tab-processes", "tab-vol3", "tab-isf"]) {
      await expect(page.getByTestId(tab)).toBeVisible();
    }
    expect(BigInt(pa)).toBeGreaterThan(0n);
    // The physical view shows, at the focused offset, exactly the process bytes at the cursor.
    const processBytes = await hexBytes(page, translated.view_path, translated.offset, 64);
    const physicalBytes = await hexBytes(page, target.view_path, target.offset, 64);
    expect(processBytes.length).toBe(64);
    expect(physicalBytes).toEqual(processBytes);
    await shot(page, "physical-after-jump.png");

    // Breadcrumb back to the kernel view: the kernel header is current again.
    await page.getByTestId("breadcrumb-kernel").click();
    await expect(page.getByTestId("breadcrumb-kernel")).toHaveAttribute("aria-current", "page", { timeout: 60_000 });
    await expect(page.getByTestId("breadcrumb-process")).toHaveCount(0);
    await expect(page.getByTestId("tab-image")).toBeVisible();
  });
});
