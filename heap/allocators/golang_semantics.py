"""Type and reachability view of a parsed Go heap (one facade for consumers).

:func:`build_go_semantics` finds the module metadata
(:mod:`~.golang_moduledata`), types the heap slots
(:mod:`~.golang_objects`) and walks them from the globals
(:mod:`~.golang_reach`). Every step is optional: an old Go release, a
capture without the binary's data pages, or an unsupported architecture
leaves :attr:`GoSemantics.module` / ``typer`` / ``reach`` ``None`` and says
why in :attr:`GoSemantics.diagnostics` -- nothing is guessed.

The chunk attributes it adds (:meth:`GoSemantics.chunk_extra`, all
additive to the parser's own ``extra``):

* ``type_name`` / ``type_source`` / ``type_via`` -- the slot's Go type
  (``aes.gcmAsm``), how it is known (``malloc_header``, ``large_type``,
  ``iface``, ``eface``, ``field``; ``heap_bits`` / ``noscan`` / ``stack``
  carry no name) and the interface or field that named it;
* ``pointer_offsets`` -- slot-relative pointer-word offsets (slots up to
  512 bytes, when known), for pointer masking;
* ``reachable`` / ``anchor`` -- whether a global reaches the slot, and the
  nearest-typed label of the path (see :meth:`~.GoReachability.anchor`).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterator, List, Optional, Sequence

from memdiver.heap.allocators.golang_meta_layouts import MIN_TYPING_MINOR
from memdiver.heap.allocators.golang_moduledata import GoModule, GoTypes, Words, find_moduledata
from memdiver.heap.allocators.golang_objects import (
    InterfaceValue, ObjectTyper, SlotType)
from memdiver.heap.allocators.golang_reach import GoReachability, walk_from_globals
from memdiver.heap.allocators.golang_runtime import ALLOCATED, go_minor
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import MappedRegion

#: Slots up to this size list their pointer offsets in the chunk ``extra``.
POINTER_OFFSETS_MAX_SLOT = 512


@dataclass
class GoSemantics:
    """Module metadata, slot typing and reachability of one Go heap."""

    module: Optional[GoModule] = None
    typer: Optional[ObjectTyper] = None
    reach: Optional[GoReachability] = None
    diagnostics: List[str] = field(default_factory=list)

    @property
    def types(self) -> Optional[GoTypes]:
        return self.typer.types if self.typer else None

    def slot_type(self, obj) -> Optional[SlotType]:
        """The slot's type: the allocator's record, else the name an edge inferred."""
        if self.typer is None:
            return None
        own = self.typer.slot_type(obj)
        if own.named or self.reach is None:
            return own
        inferred = self.reach.inferred.get(self.typer.extent(obj)[0])
        if inferred is None:
            return own
        return replace(inferred, pointer_offsets=own.pointer_offsets, base=own.base)

    def reachable(self, obj) -> Optional[bool]:
        if self.reach is None or self.typer is None:
            return None
        return self.reach.reachable(self.typer.extent(obj)[0])

    def anchor(self, obj) -> Optional[str]:
        if self.reach is None or self.typer is None:
            return None
        return self.reach.anchor(self.typer.extent(obj)[0])

    def interface_values(self, interface: Optional[str] = None,
                         dynamic: Optional[str] = None,
                         live_only: bool = True) -> Iterator[InterfaceValue]:
        """``(itab, data)`` pairs in the heap, filtered by interface/dynamic type name."""
        if self.typer is None:
            return
        for value in self.typer.interface_values(live_only):
            if (interface is None or value.interface == interface) and \
                    (dynamic is None or value.dynamic == dynamic):
                yield value

    def chunk_extra(self, obj) -> Dict[str, Any]:
        """The additive chunk attributes of one slot (empty without typing)."""
        slot = self.slot_type(obj)
        if slot is None:
            return {}
        extra: Dict[str, Any] = {"type_source": slot.source}
        if slot.name:
            extra["type_name"] = slot.name
        if slot.via:
            extra["type_via"] = slot.via
        if slot.pointer_offsets is not None and obj.size <= POINTER_OFFSETS_MAX_SLOT:
            extra["pointer_offsets"] = list(slot.pointer_offsets)
        reachable = self.reachable(obj)
        if reachable is not None and obj.span.kind != "manual":
            extra["reachable"] = reachable
            anchor = self.anchor(obj) if reachable else None
            if anchor:
                extra["anchor"] = anchor
        return extra

    def summary(self, heap) -> Dict[str, Any]:
        """Coverage facts: module, typed / named / reachable live slots."""
        out: Dict[str, Any] = {"diagnostics": list(self.diagnostics)}
        if self.module is not None:
            out["module"] = self.module.summary()
        if self.typer is None:
            return out
        out.update(_slot_counts(self, heap))
        if self.reach is not None:
            out["roots"] = self.reach.stats.get("roots", 0)
            out["reach_truncated"] = self.reach.truncated
        return out


def _slot_counts(semantics: GoSemantics, heap) -> Dict[str, Any]:
    live = named = reachable = 0
    sources: Dict[str, int] = {}
    for span in heap.spans:
        if span.kind == "manual":
            continue
        for obj in heap.iter_objects(span):
            if obj.alloc_state != ALLOCATED:
                continue
            live += 1
            slot = semantics.slot_type(obj)
            if slot is not None:
                sources[slot.source] = sources.get(slot.source, 0) + 1
                named += slot.named
            reachable += bool(semantics.reachable(obj))
    return {"live_slots": live, "named_live_slots": named,
            "reachable_live_slots": reachable, "live_slots_by_type_source": sources}


def build_go_semantics(memory: VaMemory, regions: Sequence[MappedRegion], heap,
                       walk: bool = True) -> GoSemantics:
    """Read the module metadata and, when the release supports it, type and walk *heap*."""
    semantics = GoSemantics()
    if not heap.spans:
        semantics.diagnostics.append("Go runtime metadata: no parsed spans to type")
        return semantics
    search = find_moduledata(memory, regions, heap.go_version)
    semantics.module = search.module
    semantics.diagnostics.extend(search.diagnostics)
    if search.module is None:
        return semantics
    layout = search.module.layout
    minor = go_minor(heap.go_version)
    if not layout.typing or (minor is not None and minor < MIN_TYPING_MINOR) \
            or layout.large_type_off is None:
        semantics.diagnostics.append(
            f"Go object typing needs Go >= 1.{MIN_TYPING_MINOR} allocation headers "
            f"({heap.go_version or layout.name} keeps types in heapArena.bitmap)")
        return semantics
    words = Words(memory)
    semantics.typer = ObjectTyper(heap, words, GoTypes(words, search.module),
                                  layout.large_type_off)
    if walk:
        semantics.reach = walk_from_globals(heap, semantics.typer, search.module)
        if semantics.reach.truncated:
            semantics.diagnostics.append("Go reachability walk stopped at its budget; "
                                         "slots past it read as unreachable")
    return semantics


__all__ = ["GoSemantics", "build_go_semantics", "POINTER_OFFSETS_MAX_SLOT"]
