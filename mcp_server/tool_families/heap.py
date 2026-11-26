"""Register MCP tools for allocator-aware heap analysis."""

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
    """Register the heap tools with the current session."""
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
        """Identify the heap allocator that best matches a dump.

        The result lists candidates in rank order with confidence and
        evidence. It also includes the best match and the detected platform.
        Choose an allocator to supply the verdict directly (``hinted: true``).
        Supported allocators are @ALLOCATORS@. The generic parser is a
        heuristic fallback. Use ``base_va`` for a flat raw
        dump without a ``.maps`` sidecar. Supply key material for encrypted
        Memory Slice dumps.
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
        """Summarize the heap before reading individual chunks.

        The result includes regions, a power-of-two size histogram, counts
        and byte totals by state, byte totals by role, metadata bytes, free
        list count, coverage, and parser diagnostics. Use the ``partial``
        and ``heuristic`` flags to assess the limits of the parser.
        Set ``regions`` to select mappings and ``max_chunks`` to limit the walk.
        Allocators are @ALLOCATORS@. Use ``auto`` to detect the allocator.
        A CPython result can include object types and a census in
        ``coverage.cpython``.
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
        """Return one page of chunks that match the supplied filters.

        Filter by ``state``, ``min_size``, or ``max_size``. A cached chunk
        has been freed by the program and remains marked in use by the
        allocator. A chunk with unknown state has insufficient evidence
        for an allocation-state verdict.

        Select one address window using ``va_start`` and ``va_end`` for a
        half-open virtual address range, or ``offset`` and ``length`` for
        a range in ``view``. Available views include ``vas`` for dense
        capture bytes, ``raw`` for file bytes, and ``va`` for sparse
        Memory Slice virtual memory. Use a row's ``view_offset`` with
        ``read_hex`` when that offset exists. Page numbering starts at 0.
        The maximum page size is 2000. See ``heap_summary`` for allocators.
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
        """Report the parsed chunk and byte role at one address.

        Pass exactly one virtual address or an offset in the selected view.
        The result also gives the nearest chunks above and below the address
        and the offsets within the chunk and user data, when available.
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
        """List the free lists that the allocator parser recovered.

        Use ``kind`` to filter the lists. A row gives the linked addresses and
        reports cycles or missing parsed chunk starts. An unresolved address
        can indicate a bad link, missing capture bytes, or a walk limit.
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
        """Report coalesced heap byte roles and chunk starts in a view window.

        Choose ``vas`` for packed capture bytes, ``raw`` for file bytes, or ``va``
        for sparse virtual memory where available. The window length must be
        at most 1 MiB. Runs use offsets in the selected view and omit ranges
        without an assigned role. Check ``partial`` and ``heuristic`` for parser
        limits.
        """
        return tools_heap.heap_roles_result(
            _session, dump_path, allocator, view=view, offset=offset,
            length=length, base_va=base_va, max_chunks=max_chunks,
            regions=regions,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        )
