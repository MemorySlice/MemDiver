import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import i18n from "@/i18n";

vi.mock("@/api/heap", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/heap")>();
  return {
    ...actual,
    fetchHeapDetect: vi.fn(() => new Promise(() => {})),
    fetchHeapSummary: vi.fn(() => new Promise(() => {})),
    fetchHeapChunkAt: vi.fn(),
    fetchHeapFreeLists: vi.fn(() => new Promise(() => {})),
  };
});

import { HEAP_ALLOCATORS } from "@/api/heap";
import {
  chunkAllocator,
  decodeChunkFlags,
  extraValueLabelKey,
  fieldLabelKeys,
  orderedExtraFields,
} from "@/components/heap/chunk-fields";
import { HEAP_ALLOCATOR_CHOICES } from "@/components/heap/heap-format";
import { HeapChunkInspector } from "@/components/heap/HeapChunkInspector";
import { HeapOverview } from "@/components/heap/HeapOverview";
import { __resetHeapStoreBookkeeping } from "@/stores/heap-store";
import { DETECTION, DUMP, SUMMARY, chunk, seedDump } from "./heap-fixtures";

const WINDOWS_PLATFORM = { os: "windows", arch: "aarch64", pointer_size: 8, endianness: "little", source: "msl" };
const SEG_DETECTION = {
  ...DETECTION,
  best: "segment_heap" as const,
  confidence: 1,
  platform: WINDOWS_PLATFORM,
  candidates: [
    { kind: "segment_heap" as const, score: 1, evidence: [] },
    { kind: "nt_heap" as const, score: 0.9, evidence: [] },
  ],
};
const SEG_SUMMARY = {
  ...SUMMARY, allocator: "segment_heap" as const, partial: false, version_hint: "seg_26100plus",
  platform: WINDOWS_PLATFORM,
};

/** A busy segment-heap LFH block, keys as `segheap._lfh_block` emits them (shuffled). */
const lfhBlock = chunk({
  va: 0x2_0000_1040, size: 64, header_len: 0, user_va: 0x2_0000_1040, user_len: 60, flags: null,
  bin: "seg_lfh_64",
  extra: {
    zeta: 1, unused_bytes: 4, index: 3, subsegment_va: 0x2_0000_1000, block_size: 64,
    heap_role: "process", heap_va: 0x2_0000_0000, component: "lfh", allocator: "segment_heap",
  },
});

/** A free NT backend entry inside the segment-heap layout, keys as `ntheap._entry_chunk` emits them. */
const ntEntry = chunk({
  va: 0x3_0000_0a08, size: 0x40, header_len: 8, user_va: 0x3_0000_0a10, user_len: 0x38, flags: 0x12,
  bin: "nt_backend", state: "free",
  extra: {
    residue: true, segment_offset: 1, unused_bytes_raw: 0, block_size: 0x40, segment_va: 0x3_0000_0000,
    entry_va: 0x3_0000_0a00, heap_va: 0x3_0000_0000, component: "backend", allocator: "nt_heap",
  },
});

beforeEach(() => {
  __resetHeapStoreBookkeeping();
});

describe("Windows heap allocator kinds", () => {
  it("are part of the allocator vocabulary and the selector choices", () => {
    for (const kind of ["segment_heap", "nt_heap"] as const) {
      expect(HEAP_ALLOCATORS).toContain(kind);
      expect(HEAP_ALLOCATOR_CHOICES).toContain(kind);
    }
  });

  it("have English labels", () => {
    expect(i18n.t("allocators.segment_heap", { ns: "heap" })).toBe("Windows segment heap");
    expect(i18n.t("allocators.nt_heap", { ns: "heap" })).toBe("Windows NT heap");
  });
});

describe("chunkAllocator", () => {
  it("uses a Windows chunk's own tag inside a Windows layout", () => {
    expect(chunkAllocator("segment_heap", ntEntry)).toBe("nt_heap");
    expect(chunkAllocator("nt_heap", lfhBlock)).toBe("segment_heap");
  });

  it("keeps the layout allocator elsewhere (cpython's malloc chunks stay cpython)", () => {
    const mallocChunk = chunk({ extra: { allocator: "ptmalloc2" } });
    expect(chunkAllocator("cpython", mallocChunk)).toBe("cpython");
    expect(chunkAllocator("ptmalloc2", ntEntry)).toBe("ptmalloc2");
    expect(chunkAllocator("segment_heap", chunk({ extra: {} }))).toBe("segment_heap");
  });
});

describe("orderedExtraFields for Windows heaps", () => {
  it("lists the segment-heap block fields first, then the rest", () => {
    expect(orderedExtraFields("segment_heap", lfhBlock).map(([k]) => k)).toEqual([
      "allocator", "component", "block_size", "unused_bytes", "heap_role", "heap_va",
      "subsegment_va", "index", "zeta",
    ]);
  });

  it("orders an NT chunk of a segment-heap layout by the NT heap fields", () => {
    expect(orderedExtraFields("segment_heap", ntEntry).map(([k]) => k)).toEqual([
      "allocator", "component", "block_size", "unused_bytes_raw", "residue", "heap_va", "segment_va",
      "entry_va", "segment_offset",
    ]);
  });
});

describe("Windows heap labels and values", () => {
  it("decodes NT heap entry flags, and leaves segment-heap flags alone", () => {
    expect(decodeChunkFlags("nt_heap", 0x12)).toEqual(["EXTRA_PRESENT", "LAST_ENTRY"]);
    expect(decodeChunkFlags("segment_heap", 0x12)).toBe(0x12);
  });

  it("tries the allocator-specific label key before the shared one", () => {
    expect(fieldLabelKeys("nt_heap", "index")).toEqual([
      "inspector.allocatorFieldLabels.nt_heap.index", "inspector.fieldLabels.index",
    ]);
    expect(fieldLabelKeys(null, "index")).toEqual(["inspector.fieldLabels.index"]);
  });

  it("names Windows allocator tags and components, nothing else", () => {
    expect(extraValueLabelKey("nt_heap", "allocator", "nt_heap")).toBe("allocators.nt_heap");
    expect(extraValueLabelKey("segment_heap", "component", "vs")).toBe("inspector.windowsComponents.vs");
    expect(extraValueLabelKey("segment_heap", "component", "weird")).toBeNull();
    expect(extraValueLabelKey("cpython", "allocator", "pymalloc")).toBeNull();
  });
});

describe("Windows heaps in the heap panel", () => {
  it("shows the segment heap badge and selector options in the overview", () => {
    seedDump({ detection: SEG_DETECTION, detectionStatus: "ready", summary: SEG_SUMMARY, summaryStatus: "ready" });
    render(<HeapOverview dumpPath={DUMP} />);
    expect(screen.getByTestId("heap-allocator-badge")).toHaveTextContent("Windows segment heap");
    const select = screen.getByTestId("heap-allocator-select");
    expect(within(select).getByRole("option", { name: "Windows segment heap" })).toHaveValue("segment_heap");
    expect(within(select).getByRole("option", { name: "Windows NT heap" })).toHaveValue("nt_heap");
  });

  it("shows a segment-heap LFH block's fields with labels in the chunk inspector", () => {
    seedDump({ summary: SEG_SUMMARY, summaryStatus: "ready", selectedChunk: lfhBlock });
    render(<HeapChunkInspector dumpPath={DUMP} />);
    const extra = screen.getByTestId("heap-inspector-extra");
    const labels = Array.from(extra.querySelectorAll("dt")).map((dt) => dt.textContent);
    expect(labels.slice(0, 4)).toEqual(["Heap allocator", "Heap component", "Block size", "Unused bytes"]);
    expect(extra).toHaveTextContent("Block index in subsegment");
    expect(extra.querySelector('[data-field="component"]')).toHaveTextContent("LFH (low-fragmentation heap)");
    expect(extra.querySelector('[data-field="allocator"]')).toHaveTextContent("Windows segment heap");
    expect(extra.querySelector('[data-field="heap_role"]')).toHaveTextContent("process");
  });

  it("shows an NT chunk of a segment-heap layout with NT labels and decoded flags", () => {
    seedDump({ summary: SEG_SUMMARY, summaryStatus: "ready", selectedChunk: ntEntry });
    render(<HeapChunkInspector dumpPath={DUMP} />);
    const extra = screen.getByTestId("heap-inspector-extra");
    expect(extra.querySelector('[data-field="allocator"]')).toHaveTextContent("Windows NT heap");
    expect(extra).toHaveTextContent("Freed-block residue");
    expect(extra).toHaveTextContent("Unused bytes (raw header byte)");
    expect(screen.getByTestId("heap-inspector-flags")).toHaveTextContent("EXTRA_PRESENT LAST_ENTRY");
  });
});
