import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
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
import { HEAP_POLICIES } from "@/api/types";
import { HeapPolicySelect } from "@/components/charts/HeapPolicySelect";
import { orderedExtraFields } from "@/components/heap/chunk-fields";
import { HEAP_ALLOCATOR_CHOICES } from "@/components/heap/heap-format";
import { HeapChunkInspector } from "@/components/heap/HeapChunkInspector";
import { HeapOverview } from "@/components/heap/HeapOverview";
import { __resetHeapStoreBookkeeping } from "@/stores/heap-store";
import { DETECTION, DUMP, SUMMARY, chunk, seedDump } from "./heap-fixtures";

const CPYTHON_DETECTION = {
  ...DETECTION,
  best: "cpython" as const,
  confidence: 1,
  candidates: [
    { kind: "cpython" as const, score: 1, evidence: [] },
    { kind: "ptmalloc2" as const, score: 1, evidence: [] },
  ],
};
const CPYTHON_SUMMARY = { ...SUMMARY, allocator: "cpython" as const, partial: false, version_hint: "CPython 3.12" };

const pyBlock = chunk({
  va: 0x7f00_0000_0030, size: 64, header_len: 0, user_va: 0x7f00_0000_0030, user_len: 64, flags: 3,
  bin: "pymalloc_64", state: "free",
  extra: {
    zeta: 1, index: 0, szidx: 3, pool_va: 0x7f00_0000_0000, residue: true, refcnt: 1, bytes_len: 32,
    object_size: 65, object_offset: 0, object_va: 0x7f00_0000_0030, type: "bytes", allocator: "pymalloc",
  },
});

beforeEach(() => {
  __resetHeapStoreBookkeeping();
});

describe("cpython allocator kind", () => {
  it("is part of the allocator vocabulary and the selector choices", () => {
    expect(HEAP_ALLOCATORS).toContain("cpython");
    expect(HEAP_ALLOCATOR_CHOICES).toContain("cpython");
  });

  it("has an English label", () => {
    expect(i18n.t("allocators.cpython", { ns: "heap" })).toBe("CPython (pymalloc + malloc)");
  });

  it("lists the CPython object fields first, in order, then the rest", () => {
    const keys = orderedExtraFields("cpython", pyBlock).map(([k]) => k);
    expect(keys).toEqual([
      "allocator", "type", "object_va", "object_offset", "object_size", "bytes_len", "refcnt",
      "residue", "pool_va", "szidx", "index", "zeta",
    ]);
  });

  it("shows the cpython badge, the glibc runner-up and the selector option in the overview", () => {
    seedDump({ detection: CPYTHON_DETECTION, detectionStatus: "ready", summary: CPYTHON_SUMMARY, summaryStatus: "ready" });
    render(<HeapOverview dumpPath={DUMP} />);
    expect(screen.getByTestId("heap-allocator-badge")).toHaveTextContent("CPython (pymalloc + malloc)");
    // the runner-up candidates: glibc ties at 1.0 and loses on priority
    expect(screen.getByTestId("heap-candidates")).toHaveTextContent("glibc ptmalloc2");
    const select = screen.getByTestId("heap-allocator-select");
    expect(within(select).getByRole("option", { name: "CPython (pymalloc + malloc)" })).toHaveValue("cpython");
  });

  it("shows the typed Python object fields with their labels in the chunk inspector", () => {
    seedDump({ summary: CPYTHON_SUMMARY, summaryStatus: "ready", selectedChunk: pyBlock });
    render(<HeapChunkInspector dumpPath={DUMP} />);
    const extra = screen.getByTestId("heap-inspector-extra");
    const labels = Array.from(extra.querySelectorAll("dt")).map((dt) => dt.textContent);
    expect(labels.slice(0, 4)).toEqual(["Sub-allocator", "Python type", "Object address", "Object offset in block"]);
    expect(extra).toHaveTextContent("Freed-object residue");
    expect(extra.querySelector('[data-field="type"]')).toHaveTextContent("bytes");
    // pymalloc's szidx is not a ptmalloc size word: the flags stay undecoded
    expect(screen.getByTestId("heap-inspector-flags")).not.toHaveTextContent("PREV_INUSE");
  });
});

describe("heap_policy user_data", () => {
  it("is offered by the candidate heap-policy selector with its label and hint", () => {
    expect(HEAP_POLICIES).toContain("user_data");
    const onChange = vi.fn();
    render(<HeapPolicySelect value={undefined} onChange={onChange} testId="policy" />);
    const select = screen.getByTestId("policy");
    const option = within(select).getByRole("option", { name: "User data only" });
    expect(option).toHaveValue("user_data");
    fireEvent.change(select, { target: { value: "user_data" } });
    expect(onChange).toHaveBeenCalledWith("user_data");
  });

  it("names CPython among the heaps it supports", () => {
    expect(i18n.t("candidates.policy.user_dataHint", { ns: "heap" })).toMatch(/CPython/);
    expect(i18n.t("heap.policyHint.user_data", { ns: "keyfinders" })).toMatch(/CPython/);
  });
});
