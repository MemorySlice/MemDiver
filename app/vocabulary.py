"""Publish allowed allocator, heap policy, candidate order, and byte-view names.

The choices come from the core registries and enums. REST request
models and MCP tool parameters can use the literal aliases to publish
the allowed values in their schemas. The shared pipeline defaults
(candidate order, escalation) live here too, so every surface derives
its default from one place.
"""

from __future__ import annotations

import typing
from typing import TYPE_CHECKING, Literal, Tuple

from memdiver.core.dump_source import ViewMode
from memdiver.engine.candidate_pipeline import DEFAULT_CANDIDATE_ORDER, DEFAULT_ESCALATE
from memdiver.engine.candidate_pipeline import HEAP_POLICIES as _ENGINE_HEAP_POLICIES
from memdiver.engine.candidate_pipeline import ORDERS as _ENGINE_ORDERS
from memdiver.heap.registry import reduce_ready_kinds, registered_kinds

#: Let the detector pick the allocator.
ALLOCATOR_AUTO = "auto"
#: Skip the heap analysis entirely (consensus-backed producers only).
ALLOCATOR_OFF = "off"

#: Allocators the heap parser understands: ``auto`` + every registered kind.
ALLOCATOR_CHOICES: Tuple[str, ...] = (
    (ALLOCATOR_AUTO,) + tuple(k.value for k in registered_kinds()))

#: Consensus-backed producers also accept ``off`` (no heap analysis).
PIPELINE_ALLOCATOR_CHOICES: Tuple[str, ...] = ALLOCATOR_CHOICES + (ALLOCATOR_OFF,)

#: The incremental session whose heap projections feed ``search-reduce``: the
#: reduce-ready kinds (priority order) between ``auto`` and ``off``.
SEARCH_REDUCE_ALLOCATOR_CHOICES: Tuple[str, ...] = (
    (ALLOCATOR_AUTO,) + tuple(k.value for k in reduce_ready_kinds())
    + (ALLOCATOR_OFF,))

#: The heap-block pipeline methods (Android Scudo chunks, Windows heap blocks,
#: Go heap slots), each declared once in ``app.heap_methods``. Every surface's
#: method list below is derived from this tuple, never re-typed.
HEAP_METHOD_NAMES: Tuple[str, ...] = ("scudo", "windows_heap", "go_heap")

#: ``consensus-begin``: the reduce-ready names plus the heap methods (which
#: select the Android Scudo / Windows heap-block / Go heap-slot collect session
#: rather than heap-role reduction).
CONSENSUS_BEGIN_ALLOCATOR_CHOICES: Tuple[str, ...] = (
    SEARCH_REDUCE_ALLOCATOR_CHOICES + HEAP_METHOD_NAMES)

#: Pipeline reductions: ``auto`` (the default: picked from the dumps,
#: ``app.pipeline_method``), a positional consensus, Windows heap blocks, Go
#: heap slots or Android Scudo chunks. ``scudo`` (the first heap method) is
#: last so the REST enum keeps its historical order.
PIPELINE_METHOD_CHOICES: Tuple[str, ...] = (
    "auto", "positional", *HEAP_METHOD_NAMES[1:], HEAP_METHOD_NAMES[0])

#: Parser hints of the Windows heap method (``app.heap_methods``; the producer's
#: ``app.tools_pipeline_windows.WINHEAP_ALLOCATORS`` is this tuple).
WINHEAP_ALLOCATOR_CHOICES: Tuple[str, ...] = ("auto", "segment_heap", "nt_heap")

#: Parser hints of the Go heap method (``app.heap_methods``; the producer's
#: ``app.goheap_reduce.GOHEAP_ALLOCATORS`` is this tuple).
GOHEAP_ALLOCATOR_CHOICES: Tuple[str, ...] = ("auto", "golang")

#: Allocator choices of the Android Scudo method
#: (``app.tools_pipeline_android._require_scudo``): ``auto`` requires Scudo
#: detection on the reference, ``scudo`` forces the path.
SCUDO_ALLOCATOR_CHOICES: Tuple[str, ...] = ("auto", "scudo")

#: Candidate-pipeline heap policies (off / annotate / mask / user_data).
HEAP_POLICIES: Tuple[str, ...] = tuple(_ENGINE_HEAP_POLICIES)

#: Candidate orderings (offset / rank / variance). ``DEFAULT_CANDIDATE_ORDER``
#: (re-exported from the engine) is ``rank``: floor kept, strongest first.
CANDIDATE_ORDERS: Tuple[str, ...] = tuple(_ENGINE_ORDERS)

# ``DEFAULT_ESCALATE`` (re-exported from the engine) is ``True``: a pipeline
# run sweeps the floor-free candidate set when brute force verifies no key
# (or fewer than ``expected_keys``, a minimum), and a standalone n-sweep does
# when no checkpoint finds a hit. Every surface keeps an explicit way to turn
# it off.

#: Byte views a dump can be read in (raw / vas / va), declaration order.
VIEW_MODES: Tuple[str, ...] = tuple(typing.get_args(ViewMode))

#: The VA-addressed subset (``inspect page-states``), in the same order.
VA_VIEW_MODES: Tuple[str, ...] = tuple(v for v in VIEW_MODES if v != "raw")

if TYPE_CHECKING:
    AllocatorName = str
    PipelineAllocatorName = str
    HeapPolicyName = str
    CandidateOrderName = str
    PipelineMethodName = str
    WinHeapAllocatorName = str
    GoHeapAllocatorName = str
    ScudoAllocatorName = str
else:
    AllocatorName = Literal[ALLOCATOR_CHOICES]
    PipelineAllocatorName = Literal[PIPELINE_ALLOCATOR_CHOICES]
    HeapPolicyName = Literal[HEAP_POLICIES]
    CandidateOrderName = Literal[CANDIDATE_ORDERS]
    PipelineMethodName = Literal[PIPELINE_METHOD_CHOICES]
    WinHeapAllocatorName = Literal[WINHEAP_ALLOCATOR_CHOICES]
    GoHeapAllocatorName = Literal[GOHEAP_ALLOCATOR_CHOICES]
    ScudoAllocatorName = Literal[SCUDO_ALLOCATOR_CHOICES]

__all__ = [
    "ALLOCATOR_AUTO", "ALLOCATOR_CHOICES", "ALLOCATOR_OFF", "AllocatorName",
    "CANDIDATE_ORDERS", "CandidateOrderName", "DEFAULT_CANDIDATE_ORDER", "DEFAULT_ESCALATE",
    "CONSENSUS_BEGIN_ALLOCATOR_CHOICES", "HEAP_METHOD_NAMES", "HEAP_POLICIES", "HeapPolicyName",
    "PIPELINE_ALLOCATOR_CHOICES", "PIPELINE_METHOD_CHOICES", "PipelineAllocatorName",
    "PipelineMethodName", "WINHEAP_ALLOCATOR_CHOICES", "WinHeapAllocatorName",
    "GOHEAP_ALLOCATOR_CHOICES", "GoHeapAllocatorName",
    "SCUDO_ALLOCATOR_CHOICES", "ScudoAllocatorName",
    "SEARCH_REDUCE_ALLOCATOR_CHOICES", "VA_VIEW_MODES", "VIEW_MODES",
]
