import { afterEach, describe, expect, it, vi } from "vitest";
import { getPathInfo } from "@/api/client";
import { getHuntReferenceLocation, getPipelineRun } from "@/api/pipeline";
import { copyFindingReference, resolveFindingReference } from "@/components/finding-reference/reference";

vi.mock("@/api/client", () => ({ getPathInfo: vi.fn() }));
vi.mock("@/api/pipeline", () => ({ getHuntReferenceLocation: vi.fn(), getPipelineRun: vi.fn() }));

const info = { exists: true, is_file: true, file_size: 4096, mtime_ns: "12345" } as Awaited<ReturnType<typeof getPathInfo>>;
const location = { path: "/case/capture.msl", view: "vas", offset: 256, length: 32, verify: true } as const;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

describe("finding references", () => {
  it("round trips an exact packed range without source bytes", async () => {
    vi.mocked(getPathInfo).mockResolvedValue(info);
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    await copyFindingReference(location);
    const [token] = writeText.mock.calls[0];
    expect(JSON.parse(token)).toEqual({ ...location, version: 1, size: 4096, modified: "12345" });
    expect((await resolveFindingReference(token)).ref).toMatchObject(location);
  });

  it("rejects stale and missing source files", async () => {
    const token = JSON.stringify({ ...location, version: 1, size: 4096, modified: "12345" });
    vi.mocked(getPathInfo).mockResolvedValueOnce({ ...info, mtime_ns: "12346" })
      .mockResolvedValueOnce({ ...info, exists: false });
    await expect(resolveFindingReference(token)).rejects.toThrow("has changed");
    await expect(resolveFindingReference(token)).rejects.toThrow("unavailable");
  });

  it("rejects unsafe coordinates before requesting the source", async () => {
    const token = JSON.stringify({ ...location, offset: Number.MAX_SAFE_INTEGER, version: 1, size: 4096 });
    await expect(resolveFindingReference(token)).rejects.toThrow("valid MemDiver finding reference");
    expect(getPathInfo).not.toHaveBeenCalled();
  });

  it("rejects a path containing ASCII control characters before requesting the source", async () => {
    for (const path of ["/case/a\u0000b.msl", "/case/a\nb.msl", "/case/a\u001fb.msl"]) {
      const token = JSON.stringify({ ...location, path, version: 1, size: 4096 });
      await expect(resolveFindingReference(token)).rejects.toThrow("valid MemDiver finding reference");
    }
    expect(getPathInfo).not.toHaveBeenCalled();
    vi.mocked(getPathInfo).mockResolvedValue(info);
    const ok = JSON.stringify({ ...location, path: "/case/a b.msl", version: 1, size: 4096 });
    expect((await resolveFindingReference(ok)).ref.path).toBe("/case/a b.msl");
  });

  it("reopens a Scudo hit as packed memory in the recorded first source", async () => {
    vi.mocked(getPathInfo).mockResolvedValue(info);
    vi.mocked(getPipelineRun).mockResolvedValue({
      task_id: "scudo-run", kind: "pipeline", status: "succeeded", stages: [], artifacts: [],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      params: { scudo: { allocator: "auto" }, source_paths: [location.path] },
    });
    const ref = { ...location, version: 1, size: 4096, hunt: { id: "scudo", offset: 256, kind: "scudo" } };
    expect((await resolveFindingReference(JSON.stringify(ref))).ref).toEqual(ref);
    await expect(resolveFindingReference(JSON.stringify({ ...ref, view: "raw" }))).rejects.toThrow("packed range");
    expect(getHuntReferenceLocation).not.toHaveBeenCalled();
  });

  it("reopens a Windows heap hit only against a recorded Windows heap run", async () => {
    vi.mocked(getPathInfo).mockResolvedValue(info);
    vi.mocked(getPipelineRun).mockResolvedValue({
      task_id: "winheap-run", kind: "pipeline", status: "succeeded", stages: [], artifacts: [],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      params: { windows_heap: { allocator: "auto" }, source_paths: [location.path] },
    });
    const ref = { ...location, version: 1, size: 4096, hunt: { id: "winheap", offset: 256, kind: "windows_heap" } };
    expect((await resolveFindingReference(JSON.stringify(ref))).ref).toEqual(ref);
    // The same record does not vouch for a reference claiming a Scudo run.
    const scudoRef = { ...ref, hunt: { ...ref.hunt, kind: "scudo" } };
    await expect(resolveFindingReference(JSON.stringify(scudoRef))).rejects.toThrow("packed range");
    const unknown = { ...ref, hunt: { ...ref.hunt, kind: "dlmalloc" } };
    await expect(resolveFindingReference(JSON.stringify(unknown))).rejects.toThrow("valid MemDiver finding reference");
  });

  it("reopens a Go heap hit against a run whose auto choice recorded go_heap", async () => {
    vi.mocked(getPathInfo).mockResolvedValue(info);
    vi.mocked(getPipelineRun).mockResolvedValue({
      task_id: "goheap-run", kind: "pipeline", status: "succeeded", stages: [], artifacts: [],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      params: { go_heap: { allocator: "auto" }, method_effective: "go_heap", source_paths: [location.path] },
    });
    const ref = { ...location, version: 1, size: 4096, hunt: { id: "goheap", offset: 256, kind: "go_heap" } };
    expect((await resolveFindingReference(JSON.stringify(ref))).ref).toEqual(ref);
    const windowsRef = { ...ref, hunt: { ...ref.hunt, kind: "windows_heap" } };
    await expect(resolveFindingReference(JSON.stringify(windowsRef))).rejects.toThrow("packed range");
  });

  it("revalidates an image hunt against its original process view", async () => {
    const path = "/case/process.mdview";
    vi.mocked(getPathInfo).mockResolvedValue(info);
    vi.mocked(getHuntReferenceLocation).mockResolvedValue({
      view_path: path, view_offset: 256, capture_path: "/image.lime",
      region: "heap", virtual_address: "0x1100", file_block_offset: null,
    });
    const token = JSON.stringify({ ...location, path, view: "va", version: 1, size: 4096, hunt: { id: "run", offset: 64 } });
    const resolved = await resolveFindingReference(token);
    expect(getHuntReferenceLocation).toHaveBeenCalledWith("run", 64, 32, path);
    expect(resolved.location?.capture_path).toBe("/image.lime");
  });
});
