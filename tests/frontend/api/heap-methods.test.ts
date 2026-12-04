/**
 * The heap-methods table: every per-method list in the frontend is derived
 * from it, so these pin the derivations to the values they replaced.
 */
import { describe, expect, it } from "vitest";

import {
  HEAP_FORM_KEY,
  HEAP_METHOD_LIST,
  HEAP_METHOD_WIRE,
  HEAP_METHODS,
  HEAP_WIRE_METHODS,
  heapMethodOfSummarySource,
  heapParamsBody,
  isHeapWireMethod,
  noHeapMethodPatch,
  selectedHeapMethod,
} from "@/api/heap-methods";
import { HEAP_PIPELINE_METHODS, isHeapMethodRequest } from "@/api/pipeline";
import {
  heapMethodKeyOf,
  heapMethodOf,
  methodSelectionPatch,
  pipelineMethodOf,
  reductionMethodBody,
  usePipelineStore,
} from "@/stores/pipeline-store";

const FORM = usePipelineStore.getInitialState().form;
const REDUCE = FORM.reduce;

describe("heap-methods table", () => {
  it("lists the three heap methods in precedence order", () => {
    expect(HEAP_WIRE_METHODS).toEqual(["scudo", "windows_heap", "go_heap"]);
    expect(HEAP_METHOD_LIST.map((spec) => spec.wire)).toEqual(HEAP_WIRE_METHODS);
    expect(HEAP_PIPELINE_METHODS).toEqual(["scudo", "windows_heap", "go_heap"]);
  });

  it("keys every entry by its own wire name", () => {
    for (const wire of HEAP_WIRE_METHODS) expect(HEAP_METHODS[wire].wire).toBe(wire);
  });

  it("maps wire names and form keys both ways", () => {
    expect(HEAP_FORM_KEY).toEqual({ scudo: "scudo", windows_heap: "windowsHeap", go_heap: "goHeap" });
    expect(HEAP_METHOD_WIRE).toEqual({ scudo: "scudo", windowsHeap: "windows_heap", goHeap: "go_heap" });
    for (const wire of HEAP_WIRE_METHODS) {
      expect(HEAP_METHOD_WIRE[HEAP_FORM_KEY[wire]]).toBe(wire);
      expect(heapMethodKeyOf(wire)).toBe(HEAP_FORM_KEY[wire]);
    }
  });

  it("recognises only the heap wire names", () => {
    for (const wire of HEAP_WIRE_METHODS) expect(isHeapWireMethod(wire)).toBe(true);
    for (const other of ["auto", "positional", "windowsHeap", "", null, undefined, 3]) {
      expect(isHeapWireMethod(other)).toBe(false);
    }
  });

  it("keeps the allocator choices each request field accepts", () => {
    const values = (wire: keyof typeof HEAP_METHODS) => HEAP_METHODS[wire].allocators.map((c) => c.value);
    expect(values("scudo")).toEqual(["auto", "scudo"]);
    expect(values("windows_heap")).toEqual(["auto", "segment_heap", "nt_heap"]);
    expect(values("go_heap")).toEqual(["auto", "golang"]);
    for (const spec of HEAP_METHOD_LIST) expect(spec.defaultParams).toEqual({ allocator: "auto" });
  });

  it("names the search_reduce summary source of each method", () => {
    expect(heapMethodOfSummarySource("search-reduce:scudo")).toBe("scudo");
    expect(heapMethodOfSummarySource("search-reduce:winheap")).toBe("windows_heap");
    expect(heapMethodOfSummarySource("search-reduce:goheap")).toBe("go_heap");
    expect(heapMethodOfSummarySource(undefined)).toBeNull();
    expect(heapMethodOfSummarySource("search-reduce")).toBeNull();
  });

  it("clears every heap form key in the none patch", () => {
    expect(noHeapMethodPatch()).toEqual({ scudo: null, windowsHeap: null, goHeap: null });
  });
});

describe("table-driven form helpers", () => {
  const forms = {
    scudo: { ...FORM, scudo: { allocator: "scudo" as const } },
    windows_heap: { ...FORM, windowsHeap: { allocator: "nt_heap" as const } },
    go_heap: { ...FORM, goHeap: { allocator: "golang" as const } },
  };

  it("round-trips each method through the form and the request body", () => {
    for (const wire of HEAP_WIRE_METHODS) {
      const form = forms[wire];
      expect(selectedHeapMethod(form)?.wire).toBe(wire);
      expect(heapMethodOf(form)).toBe(HEAP_FORM_KEY[wire]);
      expect(pipelineMethodOf(form)).toBe(wire);
      const body = reductionMethodBody(form);
      // Exactly what the per-method branches sent: the params object alone.
      expect(body).toEqual({ [wire]: form[HEAP_FORM_KEY[wire]] });
      expect(isHeapMethodRequest(body)).toBe(true);
      expect(heapParamsBody(form)).toEqual(body);
    }
  });

  it("keeps the old precedence when an old blob sets two methods", () => {
    const both = { ...FORM, windowsHeap: { allocator: "auto" as const }, goHeap: { allocator: "auto" as const } };
    expect(heapMethodOf(both)).toBe("windowsHeap");
    expect(reductionMethodBody(both)).toEqual({ windows_heap: { allocator: "auto" } });
    expect(heapMethodOf({ ...both, scudo: { allocator: "auto" } })).toBe("scudo");
  });

  it("sends auto / positional bodies unchanged when no heap method is set", () => {
    expect(selectedHeapMethod(FORM)).toBeNull();
    expect(heapParamsBody(FORM)).toBeNull();
    expect(reductionMethodBody(FORM)).toEqual({ method: "auto" });
    expect(reductionMethodBody({ ...FORM, autoMethod: false })).toEqual({ method: "positional", reduce: REDUCE });
    expect(heapParamsBody({})).toBeNull();
  });

  it("selects each heap method with its defaults and clears the others", () => {
    const busy = { ...FORM, emit: { name: "p" }, nsweep: { n_values: [2] } };
    for (const wire of HEAP_WIRE_METHODS) {
      const patch = methodSelectionPatch(wire, busy);
      // A method that writes its own plugin (Scudo) keeps the request, on template auto.
      const emit = HEAP_METHODS[wire].emitsPlugin ? { name: "p", template: "auto" } : null;
      const expected = { ...noHeapMethodPatch(), emit, nsweep: null,
        [HEAP_FORM_KEY[wire]]: HEAP_METHODS[wire].defaultParams };
      expect(patch).toEqual(expected);
    }
  });

  it("marks only Scudo as writing its own plugin, as app/heap_methods.py does", () => {
    expect(HEAP_WIRE_METHODS.filter((wire) => HEAP_METHODS[wire].emitsPlugin)).toEqual(["scudo"]);
  });

  it("keeps the form's own params when re-selecting a method", () => {
    expect(methodSelectionPatch("windows_heap", forms.windows_heap).windowsHeap).toEqual({ allocator: "nt_heap" });
  });
});
