import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { downloadJsonFile, downloadTextFile } from "@/utils/download";
import { downloadCsv } from "@/utils/download-csv";

const createObjectURL = vi.fn((blob: Blob) => (void blob, "blob:test"));
const revokeObjectURL = vi.fn();
let click: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.useFakeTimers();
  Object.assign(URL, { createObjectURL, revokeObjectURL });
  createObjectURL.mockClear();
  revokeObjectURL.mockClear();
  click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});

afterEach(() => {
  click.mockRestore();
  vi.useRealTimers();
});

const savedBlob = () => createObjectURL.mock.calls[0][0];
const clickedAnchor = () => click.mock.contexts[0] as HTMLAnchorElement;

describe("downloadTextFile", () => {
  it("clicks an anchor naming the file and pointing at the blob URL", async () => {
    downloadTextFile("hello", "out.txt", "text/x-python");
    expect(click).toHaveBeenCalledTimes(1);
    expect(clickedAnchor().download).toBe("out.txt");
    expect(clickedAnchor().href).toBe("blob:test");
    expect(savedBlob().type).toBe("text/x-python");
    expect(await savedBlob().text()).toBe("hello");
  });

  it("defaults to text/plain", () => {
    downloadTextFile("x", "x.txt");
    expect(savedBlob().type).toBe("text/plain");
  });

  it("revokes the object URL only after the download had time to start", () => {
    downloadTextFile("x", "x.txt");
    expect(revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1000);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:test");
  });
});

describe("downloadJsonFile", () => {
  it("saves pretty-printed JSON", async () => {
    downloadJsonFile({ a: 1 }, "a.json");
    expect(savedBlob().type).toBe("application/json");
    expect(await savedBlob().text()).toBe('{\n  "a": 1\n}');
    expect(clickedAnchor().download).toBe("a.json");
  });
});

describe("downloadCsv", () => {
  it("saves quoted CSV through the shared helper", async () => {
    downloadCsv("t.csv", [["a", "=x"], [1, null]]);
    expect(savedBlob().type).toBe("text/csv;charset=utf-8");
    expect(await savedBlob().text()).toBe('"a","\'=x"\r\n"1",""');
    expect(clickedAnchor().download).toBe("t.csv");
  });
});
