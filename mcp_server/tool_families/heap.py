"""MCP tools: heap.* allocator-aware heap analysis.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

from typing import List, Optional

from memdiver.app import tools_heap
# Same reason: the heap walk cap and chunk page size an agent sees
# advertised must be the producer's numbers.
from memdiver.app.tools_heap import (
    DEFAULT_CHUNK_PAGE_SIZE as HEAP_DEFAULT_CHUNK_PAGE_SIZE,
    DEFAULT_ROLES_LENGTH as HEAP_DEFAULT_ROLES_LENGTH,
)
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import AllocatorName
# Same reason: the heap walk cap and chunk page size an agent sees
# advertised must be the producer's numbers.
from memdiver.heap.analyze import DEFAULT_MAX_CHUNKS as HEAP_DEFAULT_MAX_CHUNKS

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: heap.* allocator-aware heap analysis."""
    _session = ctx.session

    # -- heap.* : allocator-aware heap analysis -----------------------------
    # Shared vocabulary for the six heap tools (repeated in each docstring
    # because the docstring IS the tool description an agent reads):
    # ``allocator`` is ``auto`` (detect) or one registered allocator kind; the
    # lists are the @...@ placeholders filled by ``fill_allocator_prose``.

    @mcp.tool()
    def heap_detect(
        dump_path: str, allocator: AllocatorName = "auto", base_va: Optional[int] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Identify which heap allocator produced a dump. START HERE for heap work.

        Returns ranked ``candidates`` (each with a confidence and the
        ``evidence`` behind it), the ``best`` verdict and the detected
        ``platform`` (os/arch/pointer_size). Supported allocators: @ALLOCATORS@
        (``generic`` is the heuristic fallback). ``allocator`` other
        than ``auto`` is echoed back as the verdict (``hinted: true``).
        ``base_va`` sets the VA of a flat raw dump without a ``.maps`` sidecar.
        Works on ``.msl`` (pass key material if encrypted) and raw dumps.
        """
        return tools_heap.heap_detect_result(
            _session, dump_path, allocator, base_va=base_va,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def heap_summary(
        dump_path: str, allocator: AllocatorName = "auto", base_va: Optional[int] = None,
        max_chunks: int = HEAP_DEFAULT_MAX_CHUNKS, regions: Optional[List[str]] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Whole-heap overview: the cheap first look before paging chunks.

        Parses the heap with ``allocator`` (``auto`` detects; @ALLOCATORS@)
        and returns the heap ``regions``, chunk counts and bytes per state
        (in_use/free/cached/quarantined), a power-of-two ``size_histogram``,
        ``role_bytes`` (bytes per role: chunk_header, user_data, free_link,
        free_data, allocator_meta, top, slack), ``metadata_bytes``, ``free_list_count``, ``coverage``
        and parser ``diagnostics``. ``partial``/``heuristic`` flag an
        allocator whose parse is incomplete or guessed. ``regions`` limits
        parsing to the named mappings; ``max_chunks`` caps the walk.
        ``allocator="cpython"`` (auto-detected on validated pools) parses a Python
        process: pymalloc blocks typed by ``tp_name`` plus its glibc chunks,
        freed blocks flagged ``residue``, census in ``coverage.cpython``.
        """
        return tools_heap.heap_summary_result(
            _session, dump_path, allocator, base_va=base_va,
            max_chunks=max_chunks, regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def heap_chunks(
        dump_path: str, allocator: AllocatorName = "auto", state: Optional[str] = None,
        min_size: Optional[int] = None, max_size: Optional[int] = None,
        va_start: Optional[int] = None, va_end: Optional[int] = None,
        offset: Optional[int] = None, length: Optional[int] = None,
        view: str = "vas", page: int = 0,
        page_size: int = HEAP_DEFAULT_CHUNK_PAGE_SIZE,
        base_va: Optional[int] = None, max_chunks: int = HEAP_DEFAULT_MAX_CHUNKS,
        regions: Optional[List[str]] = None, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """One page of the parsed chunk table (va, size, state, user_va, ...).

        Use to enumerate allocations, e.g. every free chunk of a key-sized
        class. Filters: ``state`` (in_use/free/cached/quarantined; cached =
        parked in tcache/fastbin, so freed though still marked in use), ``min_size``/``max_size``
        and ONE window -- ``va_start``/``va_end`` (half-open VAs) OR
        ``offset``/``length`` in ``view`` (``vas`` dense captured memory,
        ``raw`` file bytes, ``va`` sparse .msl VA view); never both. Each row
        carries ``view_offset`` so it can be opened with ``read_hex``.
        ``page`` is 0-based; ``page_size`` max 2000. Allocators as for
        ``heap_summary`` (``auto`` detects).
        """
        return tools_heap.heap_chunks_result(
            _session, dump_path, allocator, state=state, min_size=min_size,
            max_size=max_size, va_start=va_start, va_end=va_end, offset=offset,
            length=length, view=view, page=page, page_size=page_size,
            base_va=base_va, max_chunks=max_chunks, regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def heap_chunk_at(
        dump_path: str, allocator: AllocatorName = "auto", va: Optional[int] = None,
        offset: Optional[int] = None, view: str = "vas",
        base_va: Optional[int] = None, max_chunks: int = HEAP_DEFAULT_MAX_CHUNKS,
        regions: Optional[List[str]] = None, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Which heap chunk owns an address, and what role does that byte play?

        Give exactly ONE of ``va`` or ``offset`` (in ``view``: vas/raw/va).
        Use it on a candidate key hit (e.g. from ``search_bytes`` or
        ``locate_key``) to tell user data from allocator metadata. Returns
        ``found``, the containing ``chunk``, the byte's ``role``
        (chunk_header, user_data, free_link, free_data [stale payload in a
        freed chunk], allocator_meta, top, slack, none), ``offset_in_chunk``/``offset_in_user`` and the ``prev``/``next``
        neighbour chunks (nearest below/above when ``found`` is false).
        Allocators as for ``heap_summary`` (``auto`` detects).
        """
        return tools_heap.heap_chunk_at_result(
            _session, dump_path, allocator, va=va, offset=offset, view=view,
            base_va=base_va, max_chunks=max_chunks, regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def heap_free_lists(
        dump_path: str, allocator: AllocatorName = "auto", kind: Optional[str] = None,
        base_va: Optional[int] = None, max_chunks: int = HEAP_DEFAULT_MAX_CHUNKS,
        regions: Optional[List[str]] = None, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Walk the allocator's free lists (tcache bins, fastbins, ...).

        Use to find freed-but-not-wiped allocations (residual secrets) and to
        spot heap corruption. Returns every list (or only those of ``kind``;
        ``kinds`` lists what exists) with ``head_va``, the ``chunk_vas`` in
        link order, ``decoded`` (safe-linking undone), a ``cycle`` flag and a
        ``corrupt`` flag when an entry is not a parsed chunk start
        (``unresolved_vas``). Allocators as for ``heap_summary`` (``auto``
        detects); lists exist only where the allocator keeps them.
        """
        return tools_heap.heap_free_lists_result(
            _session, dump_path, allocator, kind=kind, base_va=base_va,
            max_chunks=max_chunks, regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def heap_roles(
        dump_path: str, allocator: AllocatorName = "auto", view: str = "vas",
        offset: int = 0, length: int = HEAP_DEFAULT_ROLES_LENGTH,
        base_va: Optional[int] = None, max_chunks: int = HEAP_DEFAULT_MAX_CHUNKS,
        regions: Optional[List[str]] = None, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Role of every heap byte in a window, as coalesced runs.

        Use to colour a hex window or to see at a glance which bytes of a
        region are allocator metadata vs. user data. The window is
        ``offset``/``length`` in ``view`` (``vas`` dense captured memory,
        ``raw`` file bytes, ``va`` sparse .msl VA view); ``length`` max
        1 MiB. Returns ``runs`` (``{offset, length, role}`` in view offsets,
        sorted, non-overlapping; role is chunk_header, user_data, free_link,
        free_data, allocator_meta, top or slack -- bytes in no chunk are
        omitted), ``chunk_starts`` (view offsets of chunk starts in the
        window) and the allocator's ``partial``/``heuristic`` flags.
        Allocators as for ``heap_summary`` (``auto`` detects).
        """
        return tools_heap.heap_roles_result(
            _session, dump_path, allocator, view=view, offset=offset,
            length=length, base_va=base_va, max_chunks=max_chunks,
            regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )
