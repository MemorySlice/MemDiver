"""Positive Linux frame evidence for the RAM map page inspector."""
from __future__ import annotations

from collections import Counter
from contextlib import nullcontext
from math import log2

from memdiver.core.image.context import image_context_for as _context_for
from memdiver.core.image.ram_map import PAGE, page_bytes
from memdiver.core.image.view_descriptor import read_view_descriptor as _read_descriptor
from memdiver.core.service_errors import CapabilityError, ErrorCategory

#: Total buddy-list nodes one evidence request may visit.
FREE_WALK_BUDGET = 100_000


def entropy(segments):
    """Shannon entropy over captured bytes only."""
    counts = Counter(byte for segment in segments for byte in bytes.fromhex(segment["bytes"]))
    size = sum(counts.values())
    return {
        "sample_bytes": size,
        "bits_per_byte": -sum((n / size) * log2(n / size) for n in counts.values()) if size else None,
    }


def _file_cache(kernel, reader, page_address, physical, to_phys):
    from memdiver.vol3plugins.linux import kernel_common as kc
    from memdiver.vol3plugins.linux.secrets import pagecache

    required = (("page", "mapping"), ("page", "index"), ("address_space", "host"),
                ("inode", "i_mapping"), ("inode", "i_ino"), ("address_space", "i_pages"),
                ("xarray", "xa_head"), ("xa_node", "shift"), ("xa_node", "slots"))
    layout = {f"{kind}.{member}": kc.isf_offset(kernel, kind, member)
              for kind, member in required}
    if None in layout.values():
        return None
    mapping = reader.ptr(page_address + layout["page.mapping"])
    index = reader.u64(page_address + layout["page.index"])
    if not mapping or mapping & 3 or index is None:
        return None
    inode = reader.ptr(mapping + layout["address_space.host"])
    if not inode or reader.ptr(inode + layout["inode.i_mapping"]) != mapping:
        return None
    if pagecache.mapping_page(reader, layout, mapping, index, to_phys) != physical:
        return None
    ino = reader.u64(inode + layout["inode.i_ino"])
    return {"inode": hex(inode), "inode_number": str(ino) if ino is not None else None,
            "file_offset": hex(index * PAGE), "source": "inode and page-cache xarray agree"}


def _free_list_heads(kernel):
    """``[[(order, head), ...] per pglist_data node]`` of every buddy free list."""
    from volatility3.framework import exceptions

    nodes = []
    if kernel.has_symbol("contig_page_data"):
        nodes.append(kernel.object_from_symbol("contig_page_data"))
    if kernel.has_symbol("node_data"):
        array = kernel.object_from_symbol("node_data")
        if hasattr(array, "__len__"):
            for index in range(min(len(array), 1024)):
                try:
                    ptr = array[index]
                    if ptr:
                        nodes.append(ptr.dereference())
                except exceptions.InvalidAddressException:
                    continue
    seen_nodes, groups = set(), []
    for node in nodes:
        if node.vol.offset in seen_nodes:
            continue
        seen_nodes.add(node.vol.offset)
        heads = []
        groups.append(heads)
        try:
            zones = node.node_zones
            for zone_index in range(min(len(zones), 64)):
                areas = zones[zone_index].free_area
                for order in range(min(len(areas), 24)):
                    lists = areas[order].free_list
                    for migration in range(min(len(lists), 32)):
                        heads.append((order, int(lists[migration].vol.offset)))
        except exceptions.InvalidAddressException:
            continue   # keep the lists read before the fault, as the inline walk did
    return groups


def _walk_free_list(reader, head, order, link_offset, to_phys, destination, budget):
    """``(block or None, nodes visited)`` for one buddy free list."""
    from memdiver.vol3plugins.linux import kernel_common as kc

    visited, previous = 0, head
    for page in kc.iter_list(reader, head, link_offset, limit=budget):
        visited += 1
        link = page + link_offset
        back = reader.ptr(link + reader.pointer_size)
        if not back or not kc.is_list_head(back, previous):
            break
        previous = link
        base = to_phys(page)
        size = PAGE << order
        if base is not None and base % size == 0 and base <= destination < base + size:
            return {"start": hex(base), "length": size, "order": order,
                    "source": "Linux zone buddy free list"}, visited
    return None, visited


def _free_blocks(kernel, reader, to_phys, destination, lock=None):
    """Walk allocator lists and return a positively linked block containing one PFN.

    At most :data:`FREE_WALK_BUDGET` nodes in total. ``lock`` (the image context's)
    is taken per list rather than for the whole walk, so other requests on the
    same image interleave between lists.
    """
    from volatility3.framework import exceptions
    from memdiver.vol3plugins.linux import kernel_common as kc

    guard = lock if lock is not None else nullcontext()
    with guard:
        link_offset = kc.isf_offset(kernel, "page", "buddy_list", "lru")
        if link_offset is None:
            return None
        groups = _free_list_heads(kernel)
    remaining = FREE_WALK_BUDGET
    for heads in groups:
        for order, head in heads:
            if remaining <= 0:
                return None
            try:
                with guard:
                    block, visited = _walk_free_list(reader, head, order, link_offset,
                                                     to_phys, destination, remaining)
            except exceptions.InvalidAddressException:
                break   # a faulting node: skip the rest of it, as the inline walk did
            remaining -= visited
            if block is not None:
                return block
    return None


def _evidence_errors():
    """Errors a kernel-profile / vol3 read raises for a page the image cannot explain."""
    from volatility3.framework import exceptions
    return (exceptions.VolatilityException, AttributeError, TypeError, ValueError, KeyError)


def _evidence_failed(exc: BaseException) -> CapabilityError:
    return CapabilityError(f"Kernel page evidence is unavailable for this image: "
                           f"{type(exc).__name__}: {exc}"[:500],
                           category=ErrorCategory.PRECONDITION, code="ram_map_evidence_failed")


def _page_metadata(context, pfn, result):
    """Read the ``struct page`` facts; return the vmemmap ``(kernel, reader, base, size)``."""
    from volatility3.framework import exceptions
    from memdiver.vol3plugins.linux import kernel_common as kc

    kernel, layer, reader = kc.kernel_reader(context.context, context.kernel.name)
    symbol = kc.symbol_address(kernel, "vmemmap_base", layer)
    base = reader.ptr(symbol) if symbol else None
    size = kc.isf_size(kernel, "page")
    if not base or not size:
        return None
    try:
        page = kernel.object("page", offset=base + pfn * size, absolute=True)
        result["slab"] = "PG_slab" in page.get_flags_list()
        result["metadata_available"] = bool(page.pageflags_enum)
    except (exceptions.VolatilityException, AttributeError):
        pass
    return kernel, reader, base, size


def inspect_evidence(view_path, pfn):
    from volatility3.framework import exceptions

    path, descriptor = _read_descriptor(view_path)
    context = _context_for(descriptor, path)
    segments = page_bytes(view_path, pfn)
    result = {"entropy": entropy(segments), "slab": False, "cache": None, "free": None,
              "metadata_available": False}
    if not segments or not context.has_kernel:
        return result

    physical = pfn * PAGE
    try:
        with context.lock:
            layout = _page_metadata(context, pfn, result)
            if layout is None:
                return result
            kernel, reader, base, size = layout

            def to_phys(address):
                delta = context.canonical_kernel_va(address) - base
                return (delta // size) * PAGE if delta >= 0 and delta % size == 0 else None

            result["cache"] = _file_cache(kernel, reader, base + pfn * size, physical, to_phys)
        try:
            result["free"] = _free_blocks(kernel, reader, to_phys, physical, lock=context.lock)
        except (exceptions.VolatilityException, AttributeError, TypeError):
            pass
    except _evidence_errors() as exc:
        raise _evidence_failed(exc) from exc
    return result
