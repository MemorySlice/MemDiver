"""Choice vocabularies shared by every surface (CLI, web API, MCP).

Each tuple is DERIVED from the code that owns the words, never re-typed:

* allocator kinds -- the heap allocator registry
  (:func:`memdiver.heap.registry.registered_kinds`, ``AllocatorKind``
  declaration order), plus the ``"auto"`` / ``"off"`` sentinels;
* heap policies -- :data:`memdiver.engine.candidate_pipeline.HEAP_POLICIES`;
* byte views -- :data:`memdiver.core.dump_source.ViewMode` (declaration order).

The ``*Name`` aliases are ``Literal`` types built from those tuples, so a web
request model or an MCP tool parameter annotated with one publishes the list as
a JSON-schema ``enum`` (and rejects anything else before the producer runs).
Type checkers see plain ``str``: the members are only known at import time.
"""

from __future__ import annotations

import typing
from typing import TYPE_CHECKING, Literal, Tuple

from memdiver.core.dump_source import ViewMode
from memdiver.engine.candidate_pipeline import HEAP_POLICIES as _ENGINE_HEAP_POLICIES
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

#: ``consensus-begin``: the reduce-ready names plus ``scudo`` (which selects the
#: Android Scudo collect session rather than heap-role reduction).
CONSENSUS_BEGIN_ALLOCATOR_CHOICES: Tuple[str, ...] = (
    SEARCH_REDUCE_ALLOCATOR_CHOICES + ("scudo",))

#: Candidate-pipeline heap policies (off / annotate / mask / user_data).
HEAP_POLICIES: Tuple[str, ...] = tuple(_ENGINE_HEAP_POLICIES)

#: Byte views a dump can be read in (raw / vas / va), declaration order.
VIEW_MODES: Tuple[str, ...] = tuple(typing.get_args(ViewMode))

#: The VA-addressed subset (``inspect page-states``), in the same order.
VA_VIEW_MODES: Tuple[str, ...] = tuple(v for v in VIEW_MODES if v != "raw")

if TYPE_CHECKING:
    AllocatorName = str
    PipelineAllocatorName = str
    HeapPolicyName = str
else:
    AllocatorName = Literal[ALLOCATOR_CHOICES]
    PipelineAllocatorName = Literal[PIPELINE_ALLOCATOR_CHOICES]
    HeapPolicyName = Literal[HEAP_POLICIES]

__all__ = [
    "ALLOCATOR_AUTO", "ALLOCATOR_CHOICES", "ALLOCATOR_OFF", "AllocatorName",
    "CONSENSUS_BEGIN_ALLOCATOR_CHOICES", "HEAP_POLICIES", "HeapPolicyName",
    "PIPELINE_ALLOCATOR_CHOICES", "PipelineAllocatorName",
    "SEARCH_REDUCE_ALLOCATOR_CHOICES", "VA_VIEW_MODES", "VIEW_MODES",
]
