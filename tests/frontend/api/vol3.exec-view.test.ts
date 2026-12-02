import { afterEach, describe, expect, it, vi } from "vitest";

import { execVol3OnView } from "@/api/vol3";
import { buildExecViewRequest } from "@/components/vol3/vol3-exec-view";

afterEach(() => vi.unstubAllGlobals());

describe("execVol3OnView", () => {
  it("sends async:false (compact keeps false) so a short run stays inline", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, text: async () => '{"ok":true}' });
    vi.stubGlobal("fetch", fetchMock);
    const request = buildExecViewRequest({
      plugin: "linux.dmcrypt", viewPath: "/k.mdview", args: "", symbolDirs: "", timeoutS: "20", asJob: false });
    await execVol3OnView(request);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/vol3/exec-view");
    expect(JSON.parse(init.body as string)).toMatchObject({ async: false, timeout_s: 20, view_path: "/k.mdview" });
  });
});
