"""Build allocator descriptors for the built-in registry.

Each parser supplies a probe and a parse function. The descriptor
combines the probe with name and platform evidence. It also declares
coverage levels and downstream capabilities such as user-data filtering.

Parsers can supply an object provider for alignment and census builders
for text reports. The registry uses the descriptors to generate allocator
choices and help text.
"""

from __future__ import annotations

import logging
from types import ModuleType
from typing import Any, Callable, Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from memdiver.heap.allocators import (cpython, generic, golang, jemalloc, libmalloc,
                                      mallocng, ntheap, ptmalloc2, scudo, segheap)
from memdiver.heap.detect import evidence_score, name_signals
from memdiver.heap.model import AllocatorKind, Evidence
from memdiver.heap.registry import (OS_ANY, OS_LINUX, OS_MACOS, OS_WINDOWS,
                                    AllocatorDescriptor, CensusFn, DetectContext,
                                    DetectFn, DetectScore, ObjectProviderFn,
                                    ParseFn, register_allocator)

ProbeFn = Callable[[DetectContext], DetectScore]

logger = logging.getLogger("memdiver.heap.builtin")


def _levels(*names: str) -> FrozenSet[str]:
    return frozenset(names)


def name_detector(kind: AllocatorKind,
                  probe: Optional[ProbeFn] = None) -> DetectFn:
    """Build a detector that combines name evidence with an optional content probe.

    Combine the scores with ``1 - (1 - names) * (1 - probe)``.
    If the probe raises, keep the name evidence and record the failure.
    """

    def detect(ctx: DetectContext) -> DetectScore:
        evidence = name_signals(kind, ctx)
        score = evidence_score(evidence)
        if probe is None:
            return DetectScore(score, evidence)
        probed = _run_probe(kind, probe, ctx)
        combined = 1.0 - (1.0 - score) * (1.0 - probed.score)
        return DetectScore(combined, evidence + list(probed.evidence))

    detect.__name__ = f"detect_{kind.value}"
    return detect


def _run_probe(kind: AllocatorKind, probe: ProbeFn,
               ctx: DetectContext) -> DetectScore:
    try:
        return probe(ctx)
    except Exception as exc:  # noqa: BLE001 — keep the name evidence alive
        logger.debug("Allocator probe %s failed", kind.value, exc_info=True)
        return DetectScore(0.0, [Evidence(
            "probe_error", f"{kind.value} content probe raised {exc!r}", 0.0)])


class BuiltinSpec(NamedTuple):
    """Define a built-in allocator's priority, capabilities, and parser hooks."""
    kind: AllocatorKind
    priority: int
    levels: FrozenSet[str]
    partial: bool = False
    heuristic: bool = False
    parse: Optional[ParseFn] = None
    probe: Optional[ProbeFn] = None
    reduce_ready: bool = False
    opt_in: bool = False
    os_family: str = OS_ANY
    user_data_ready: bool = False
    object_provider: Optional[ObjectProviderFn] = None
    census_blocks: Tuple[CensusFn, ...] = ()


_PARSER_MODULES: Tuple[ModuleType, ...] = (ptmalloc2, scudo, mallocng, jemalloc, golang,
                                           generic, cpython, segheap, ntheap, libmalloc)


def _parser_overrides() -> Dict[AllocatorKind, Tuple[ProbeFn, ParseFn]]:
    """Collect ``(probe, parse)`` pairs from every allocator parser module."""
    overrides: Dict[AllocatorKind, Tuple[ProbeFn, ParseFn]] = {}
    for module in _PARSER_MODULES:
        overrides.update(module.DESCRIPTOR_OVERRIDES)
    return overrides


def _module_hooks(name: str) -> Dict[AllocatorKind, Any]:
    """The optional ``{kind: hook}`` map *name* of every allocator parser module."""
    hooks: Dict[AllocatorKind, Any] = {}
    for module in _PARSER_MODULES:
        hooks.update(getattr(module, name, {}))
    return hooks


_OVERRIDES = _parser_overrides()
_OBJECT_PROVIDERS = _module_hooks("OBJECT_PROVIDERS")
_CENSUS_BLOCKS = _module_hooks("CENSUS_BLOCKS")


def _spec(kind: AllocatorKind, priority: int, levels: FrozenSet[str],
          *, os_family: str, partial: bool = False, heuristic: bool = False,
          reduce_ready: bool = False, opt_in: bool = False,
          user_data_ready: bool = False) -> BuiltinSpec:
    probe, parse = _OVERRIDES[kind]
    return BuiltinSpec(kind, priority, levels, partial, heuristic,
                       parse=parse, probe=probe, reduce_ready=reduce_ready,
                       opt_in=opt_in, os_family=os_family,
                       user_data_ready=user_data_ready,
                       object_provider=_OBJECT_PROVIDERS.get(kind),
                       census_blocks=_CENSUS_BLOCKS.get(kind, ()))


#: ``os_family``: glibc / scudo / musl / dlmalloc / jemalloc are parsed with
#: their Linux / Android layouts and score 0 on a Windows process (a Windows
#: private heap only resembles their headers by chance); Go and CPython run on
#: Windows too, and ``generic`` is OS-agnostic. ``user_data_ready``: the
#: validation record of each ``True`` lives on ``USER_DATA_ALLOCATORS``
#: (app/_pipeline_heap.py).
BUILTIN_SPECS: List[BuiltinSpec] = [
    _spec(AllocatorKind.PTMALLOC2, 50, _levels("L0", "L1", "L2", "L3"),
          os_family=OS_LINUX, reduce_ready=True, user_data_ready=True),
    _spec(AllocatorKind.SCUDO, 50, _levels("L0", "L1", "L2"), os_family=OS_LINUX,
          partial=True),
    _spec(AllocatorKind.MALLOCNG, 50, _levels("L0", "L1", "L2"), os_family=OS_LINUX),
    _spec(AllocatorKind.DLMALLOC, 40, _levels("L0", "L1", "L2"), os_family=OS_LINUX),
    _spec(AllocatorKind.JEMALLOC, 30, _levels("L0", "L1"), os_family=OS_LINUX,
          partial=True),
    # Above ptmalloc2: a cgo binary maps glibc too, but its validated Go heap
    # (probe_golang scores 1.0 only on validated mspans) is the primary allocator.
    # user_data_ready / reduce_ready since 2026-11-29, once span-less arena pages
    # became chunks (bin "spanless_pages": FREE_DATA, or USER_DATA when unproven):
    # the positional reduce (default floor, order rank) kept under heap_policy
    # user_data exactly the keys of heap_policy off -- same count and identity --
    # in all 153 runs: gocryptfs (Go 1.22.1) N=3/5/10, every reference (11 of 13
    # master keys whole under both; 33.7 MB -> 5.5 MB, 454k -> 17k regions) and
    # wireguard-go (Go 1.25.12) 28 role x phase groups x 5 references (1242/1242
    # keys; 8 were lost before the span-less pages; 106.9 MB -> 3.1 MB,
    # 1.53M -> 47k regions). The session search-reduce (consensus-begin
    # --allocator auto, search-reduce --heap-policy user_data) on gocryptfs N=5
    # kept the reference's master key whole, as off did, in 93 regions / 470 KB.
    _spec(AllocatorKind.GOLANG, 60, _levels("L0", "L1", "L2"), os_family=OS_ANY,
          partial=True, reduce_ready=True, user_data_ready=True),
    # Above ptmalloc2: a CPython process is also a glibc process, but its
    # layout is the composite pymalloc + malloc heap (the ptmalloc2 chunks
    # outside pymalloc pools stay in it). probe_cpython scores 0 without
    # validated pools, so such a process still detects as ptmalloc2.
    # reduce_ready: a session reduce ("auto") on a Python process must not
    # turn unsupported now that it detects as cpython; user_data was checked
    # on capture v2b's Paramiko processes (app/_pipeline_heap.py).
    _spec(AllocatorKind.CPYTHON, 55, _levels("L0", "L1", "L2", "L3"),
          os_family=OS_ANY, reduce_ready=True, user_data_ready=True),
    # Windows segment heap: probe_segment_heap scores 0 without ntdll.dll / a
    # windows platform (no memory read) and without a self-pointer-validated
    # _SEGMENT_HEAP header, so no Linux / Android verdict can change.
    # reduce_ready: a session reduce ("auto") on a Windows process resolves to
    # the segment heap instead of turning unsupported; its user_data map was
    # checked on real ssh.exe dumps (app/_pipeline_heap.py) and the session
    # path re-measured on the same three-dump sets.
    _spec(AllocatorKind.SEGMENT_HEAP, 50, _levels("L0", "L1", "L2"),
          os_family=OS_WINDOWS, reduce_ready=True, user_data_ready=True),
    # Windows NT heap. L3 = FreeLists cross-check. No longer partial (2026-11-29):
    # backend, FreeLists and the LFH front end are verified on real Win10 22H2
    # (19045) x64 ssh.exe minidumps whose PEB.ProcessHeap is an NT heap -- 4
    # processes, 178 LFH subsegments, 11,719 blocks: RtlpLFHKey recovered by
    # known plaintext (and found once in ntdll's .data), every block header
    # decodes, every BusyBitmap bit agrees with its UnusedBytes, every subsegment
    # tiles its UserBlocks entry, explained == committed bytes, and all 8 proven
    # session keys land at offset 0 of busy 0x50-byte LFH blocks (requested 64).
    # VirtualAlloc'd blocks remain synthetic-only (no real NT heap had one).
    # Below the segment heap: probe_ntheap only scores 1.0 when PEB.ProcessHeap is
    # an NT heap, or (PEB unreachable) on an LFH / >= 256 KiB heap -- in that last
    # case a validated segment heap also scores 1.0 and wins the tie, as the
    # default heap of every modern Windows process. reduce_ready since
    # 2026-11-29: the session search-reduce path (app/_pipeline_heap.py) was
    # re-measured on those 4 NT-primary dumps (each as reference, default floor
    # and --min-variance 1): heap_policy user_data kept exactly the key coverage
    # of heap_policy off in all 16 runs -- 8/8 proven keys whole at the default
    # floor -- while cutting ~86k regions / 5.2 MB to 174-192 regions / ~13 KB.
    _spec(AllocatorKind.NTHEAP, 45, _levels("L0", "L1", "L2", "L3"),
          os_family=OS_WINDOWS, reduce_ready=True, user_data_ready=True),
    _spec(AllocatorKind.LIBMALLOC, 50, _levels("L0", "L1", "L2"), os_family=OS_MACOS, partial=True),
    _spec(AllocatorKind.GENERIC, 0, _levels("L0", "L1"), os_family=OS_ANY,
          heuristic=True),
]


def builtin_descriptor(spec: BuiltinSpec) -> AllocatorDescriptor:
    """Build a registry descriptor with name evidence and a content probe."""
    return AllocatorDescriptor(
        kind=spec.kind, detect=name_detector(spec.kind, spec.probe),
        parse=spec.parse, priority=spec.priority, levels=spec.levels,
        partial=spec.partial, heuristic=spec.heuristic,
        reduce_ready=spec.reduce_ready, opt_in=spec.opt_in,
        os_family=spec.os_family, user_data_ready=spec.user_data_ready,
        object_provider=spec.object_provider, census_blocks=spec.census_blocks,
    )


def register_builtin_allocators() -> None:
    """Register the built-ins while preserving any earlier descriptor for the same kind."""
    for spec in BUILTIN_SPECS:
        register_allocator(builtin_descriptor(spec), replace=False)
