/**
 * The heap reduction methods (Android Scudo chunk, Windows heap block, Go heap
 * slot) in ONE table, keyed by the wire name the request's ``method`` and the
 * params field both use. Everything that used to list the three methods by
 * hand (request body, form selection, method radios, allocator controls,
 * hunt-reference kinds, summary capture) is derived from ``HEAP_METHODS``.
 *
 * Only type imports from ``./pipeline``: that module imports this one at
 * runtime, so a value import back would form a cycle.
 */

import type { GoHeapParams, PipelineRunRequest, ScudoParams, WindowsHeapParams } from "./pipeline";
import { GO_HEAP_REDUCE_SOURCE, SCUDO_REDUCE_SOURCE, WINDOWS_HEAP_REDUCE_SOURCE } from "./progress-events";

/** The wire name of a heap method: the request's ``method`` value and its params field. */
export type HeapWireMethod = "scudo" | "windows_heap" | "go_heap";

/** The params object each method's request field carries. */
export interface HeapParamsByWire {
  scudo: ScudoParams;
  windows_heap: WindowsHeapParams;
  go_heap: GoHeapParams;
}

/** The pipeline form field that holds each method's params (also its i18n key prefix). */
export interface HeapFormKeyByWire {
  scudo: "scudo";
  windows_heap: "windowsHeap";
  go_heap: "goHeap";
}

/** Which heap method the form selects; doubles as the i18n key prefix of its copy. */
export type HeapMethodKey = HeapFormKeyByWire[HeapWireMethod];

/** The heap-method fields of a pipeline form; any of them may be absent on an older shape. */
export type HeapParamsForm = {
  [W in HeapWireMethod as HeapFormKeyByWire[W]]?: HeapParamsByWire[W] | null;
};

/** The heap-method params fields of a run request. */
export type HeapParamsBody = Pick<PipelineRunRequest, HeapWireMethod>;

/** One allocator option; ``labelKey`` is a ``pipeline`` namespace i18n key. */
export interface AllocatorChoice<A extends string = string> {
  value: A;
  labelKey: string;
  testId?: string;
}

export interface HeapMethodSpec<W extends HeapWireMethod = HeapWireMethod> {
  wire: W;
  formKey: HeapFormKeyByWire[W];
  /** The params a fresh selection of the method starts from. */
  defaultParams: HeapParamsByWire[W];
  /** ``radio``: one radio per choice; ``select``: a dropdown. */
  allocatorControl: "radio" | "select";
  /** Radio group name (``radio``) or the select's test id (``select``). */
  allocatorControlId: string;
  allocators: readonly AllocatorChoice<HeapParamsByWire[W]["allocator"]>[];
  /** ``pipeline`` namespace i18n keys of the method radio. */
  labelKey: string;
  hintKey: string;
  radioTestId: string;
  /** ``source`` of the search_reduce ``stage_end`` summary this method emits. */
  summarySource: string;
  /**
   * Whether the method writes its own Volatility 3 plugin (``HeapMethodSpec.emits_plugin``
   * in app/heap_methods.py): Scudo's ``scudo_block`` plugin, template ``auto`` only.
   */
  emitsPlugin: boolean;
}

const METHOD_COPY = "stages.thresholds.method";

type HeapMethodTable = { [W in HeapWireMethod]: HeapMethodSpec<W> };

export const HEAP_METHODS: HeapMethodTable = {
  scudo: {
    wire: "scudo",
    formKey: "scudo",
    defaultParams: { allocator: "auto" },
    allocatorControl: "radio",
    allocatorControlId: "pipeline-scudo-allocator",
    allocators: [
      { value: "auto", labelKey: `${METHOD_COPY}.allocatorAuto` },
      { value: "scudo", labelKey: `${METHOD_COPY}.allocatorForce`, testId: "pipeline-scudo-force" },
    ],
    labelKey: `${METHOD_COPY}.scudo`,
    hintKey: `${METHOD_COPY}.scudoHint`,
    radioTestId: "pipeline-method-scudo",
    summarySource: SCUDO_REDUCE_SOURCE,
    emitsPlugin: true,
  },
  windows_heap: {
    wire: "windows_heap",
    formKey: "windowsHeap",
    defaultParams: { allocator: "auto" },
    allocatorControl: "select",
    allocatorControlId: "pipeline-windows-heap-allocator",
    allocators: (["auto", "segment_heap", "nt_heap"] as const).map((value) => (
      { value, labelKey: `${METHOD_COPY}.windowsHeapAllocator.${value}` })),
    labelKey: `${METHOD_COPY}.windowsHeap`,
    hintKey: `${METHOD_COPY}.windowsHeapHint`,
    radioTestId: "pipeline-method-windows-heap",
    summarySource: WINDOWS_HEAP_REDUCE_SOURCE,
    emitsPlugin: false,
  },
  go_heap: {
    wire: "go_heap",
    formKey: "goHeap",
    defaultParams: { allocator: "auto" },
    allocatorControl: "select",
    allocatorControlId: "pipeline-go-heap-allocator",
    allocators: (["auto", "golang"] as const).map((value) => (
      { value, labelKey: `${METHOD_COPY}.goHeapAllocator.${value}` })),
    labelKey: `${METHOD_COPY}.goHeap`,
    hintKey: `${METHOD_COPY}.goHeapHint`,
    radioTestId: "pipeline-method-go-heap",
    summarySource: GO_HEAP_REDUCE_SOURCE,
    emitsPlugin: false,
  },
};

/** The wire names in precedence order (a form with two set picks the first). */
export const HEAP_WIRE_METHODS: readonly HeapWireMethod[] = ["scudo", "windows_heap", "go_heap"];

/** The table's entries in ``HEAP_WIRE_METHODS`` order. */
export const HEAP_METHOD_LIST: readonly HeapMethodSpec[] = HEAP_WIRE_METHODS.map((wire) => HEAP_METHODS[wire]);

export function isHeapWireMethod(value: unknown): value is HeapWireMethod {
  return typeof value === "string" && (HEAP_WIRE_METHODS as readonly string[]).includes(value);
}

/** The form key of each wire name. */
export const HEAP_FORM_KEY = Object.fromEntries(
  HEAP_METHOD_LIST.map((spec) => [spec.wire, spec.formKey]),
) as Record<HeapWireMethod, HeapMethodKey> as HeapFormKeyByWire;

/** The wire name of each form key. */
export const HEAP_METHOD_WIRE = Object.fromEntries(
  HEAP_METHOD_LIST.map((spec) => [spec.formKey, spec.wire]),
) as Record<HeapMethodKey, HeapWireMethod>;

/** The form patch that clears every heap method. */
export function noHeapMethodPatch(): Record<HeapMethodKey, null> {
  return Object.fromEntries(HEAP_METHOD_LIST.map((spec) => [spec.formKey, null])) as Record<HeapMethodKey, null>;
}

/** The method the form selects (first set params field), ``null`` for none. */
export function selectedHeapMethod(form: HeapParamsForm): HeapMethodSpec | null {
  return HEAP_METHOD_LIST.find((spec) => form[spec.formKey] != null) ?? null;
}

/** The request params field of the form's heap method, ``null`` when none is selected. */
export function heapParamsBody(form: HeapParamsForm): HeapParamsBody | null {
  const spec = HEAP_METHOD_LIST.find((entry) => form[entry.formKey]);
  return spec ? { [spec.wire]: form[spec.formKey] } as HeapParamsBody : null;
}

/**
 * The heap method that produced a search_reduce summary, from its ``source``;
 * ``null`` for a positional summary. The summary's ``source`` is the only
 * method mark every heap summary carries: the Scudo one has no ``method``
 * field, and an ``auto`` run's resolved method only arrives later on ``done``.
 */
export function heapMethodOfSummarySource(source: unknown): HeapWireMethod | null {
  return HEAP_METHOD_LIST.find((spec) => spec.summarySource === source)?.wire ?? null;
}
