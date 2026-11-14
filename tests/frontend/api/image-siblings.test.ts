import { afterEach, describe, expect, it, vi } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { startSiblingDiffJob, startSiblingsJob } from "@/api/image-siblings";

afterEach(() => vi.unstubAllGlobals());

function stubFetch() {
  const fn = vi.fn(async () => new Response(JSON.stringify({ task_id: "t", status: "pending" }), { status: 200 }));
  vi.stubGlobal("fetch", fn);
  return fn;
}
const sent = (fn: ReturnType<typeof stubFetch>) => {
  const [url, init] = fn.mock.calls[0] as unknown as [string, RequestInit];
  return { url, body: JSON.parse(init.body as string) };
};

describe("sibling client", () => {
  it("posts the siblings job, dropping blank fields", async () => {
    const fn = stubFetch();
    await startSiblingsJob({ image_path: "/x.lime", case_dir: "", open_views: true });
    expect(sent(fn)).toEqual({ url: "/api/image/siblings", body: { image_path: "/x.lime", open_views: true } });
  });
  it("posts the differential job with the member pids", async () => {
    const fn = stubFetch();
    await startSiblingDiffJob({ image_path: "/x.lime", pids: [1, 2], isf: "/k.json" });
    expect(sent(fn)).toEqual({
      url: "/api/image/sibling-diff", body: { image_path: "/x.lime", pids: [1, 2], isf: "/k.json" } });
  });
});

describe("sibling i18n", () => {
  const root = resolve(__dirname, "../../../frontend/src/i18n/locales");
  const keysOf = (o: unknown, prefix = ""): string[] =>
    Object.entries(o as Record<string, unknown>).flatMap(([k, v]) =>
      typeof v === "object" && v !== null ? keysOf(v, `${prefix}${k}.`) : [`${prefix}${k}`]);
  it("has every sibling key in every locale", () => {
    const locales = readdirSync(root);
    const keys = (lng: string) => keysOf(
      JSON.parse(readFileSync(resolve(root, lng, "image.json"), "utf8")).siblings).sort();
    const en = keys("en");
    expect(en.length).toBeGreaterThan(30);
    for (const lng of locales) expect(keys(lng)).toEqual(en);
  });
});
