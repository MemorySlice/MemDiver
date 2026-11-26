"""Expose allocator detection, heap layout, and byte roles over HTTP.

The routes share the heap service with the CLI and MCP tools.
Virtual addresses use integers. Passphrase, symmetric key, or KEM
key material applies to the current request.
"""

from __future__ import annotations

import logging
from typing import Callable, List, Optional

from fastapi import APIRouter, Depends, Query

from memdiver.api.dependencies import get_tool_session
from memdiver.api.services.key_material import decode_key_material
from memdiver.app import tools_heap
from memdiver.app.composition import key_material_scope
from memdiver.app.session import ToolSession
from memdiver.app.vocabulary import AllocatorName

logger = logging.getLogger("memdiver.api.routers.heap")

router = APIRouter()


def _keyed_payload(passphrase: Optional[str], key_hex: Optional[str],
                   kem_key_hex: Optional[str], produce: Callable):
    """Apply the request's key material and return the heap result payload."""
    with key_material_scope(decode_key_material(passphrase, key_hex, kem_key_hex)):
        return produce().payload


@router.get("/detect")
def heap_detect(
    dump_path: str,
    allocator: AllocatorName = "auto",
    base_va: Optional[int] = Query(None, ge=0),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Rank allocator candidates and report their evidence.

    A supplied allocator becomes the result with ``hinted`` set to true.
    """
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_detect_result(
                              session, dump_path, allocator, base_va=base_va))


@router.get("/summary")
def heap_summary(
    dump_path: str,
    allocator: AllocatorName = "auto",
    base_va: Optional[int] = Query(None, ge=0),
    max_chunks: int = Query(tools_heap.DEFAULT_MAX_CHUNKS, ge=1),
    regions: Optional[List[str]] = Query(None),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Summarize the parsed heap with state totals, coverage, and diagnostics."""
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_summary_result(
                              session, dump_path, allocator, base_va=base_va,
                              max_chunks=max_chunks, regions=regions))


@router.get("/chunks")
def heap_chunks(
    dump_path: str,
    allocator: AllocatorName = "auto",
    state: Optional[str] = None,
    min_size: Optional[int] = Query(None, ge=0),
    max_size: Optional[int] = Query(None, ge=0),
    va_start: Optional[int] = Query(None, ge=0),
    va_end: Optional[int] = Query(None, ge=0),
    offset: Optional[int] = None,
    length: Optional[int] = None,
    view: str = "vas",
    page: int = 0,
    page_size: int = tools_heap.DEFAULT_CHUNK_PAGE_SIZE,
    base_va: Optional[int] = Query(None, ge=0),
    max_chunks: int = Query(tools_heap.DEFAULT_MAX_CHUNKS, ge=1),
    regions: Optional[List[str]] = Query(None),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Return a page of chunks filtered by state, size, or address window.

    Use virtual address bounds or an offset and length in the selected
    view. Page numbering starts at zero and the maximum size is 2,000.
    """
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_chunks_result(
                              session, dump_path, allocator, state=state,
                              min_size=min_size, max_size=max_size,
                              va_start=va_start, va_end=va_end,
                              offset=offset, length=length, view=view,
                              page=page, page_size=page_size, base_va=base_va,
                              max_chunks=max_chunks, regions=regions))


@router.get("/chunk-at")
def heap_chunk_at(
    dump_path: str,
    allocator: AllocatorName = "auto",
    va: Optional[int] = Query(None, ge=0),
    offset: Optional[int] = Query(None, ge=0),
    view: str = "vas",
    base_va: Optional[int] = Query(None, ge=0),
    max_chunks: int = Query(tools_heap.DEFAULT_MAX_CHUNKS, ge=1),
    regions: Optional[List[str]] = Query(None),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Report the containing chunk, byte role, and neighbors at one address.

    Supply either a virtual address or an offset in the selected view.
    """
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_chunk_at_result(
                              session, dump_path, allocator, va=va,
                              offset=offset, view=view, base_va=base_va,
                              max_chunks=max_chunks, regions=regions))


@router.get("/free-lists")
def heap_free_lists(
    dump_path: str,
    allocator: AllocatorName = "auto",
    kind: Optional[str] = None,
    base_va: Optional[int] = Query(None, ge=0),
    max_chunks: int = Query(tools_heap.DEFAULT_MAX_CHUNKS, ge=1),
    regions: Optional[List[str]] = Query(None),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Return parsed free lists with cycle and unresolved-address flags."""
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_free_lists_result(
                              session, dump_path, allocator, kind=kind,
                              base_va=base_va, max_chunks=max_chunks,
                              regions=regions))


@router.get("/roles")
def heap_roles(
    dump_path: str,
    allocator: AllocatorName = "auto",
    view: str = "vas",
    offset: int = 0,
    length: int = tools_heap.DEFAULT_ROLES_LENGTH,
    base_va: Optional[int] = Query(None, ge=0),
    max_chunks: int = Query(tools_heap.DEFAULT_MAX_CHUNKS, ge=1),
    regions: Optional[List[str]] = Query(None),
    passphrase: Optional[str] = None,
    key_hex: Optional[str] = None,
    kem_key_hex: Optional[str] = None,
    session: ToolSession = Depends(get_tool_session),
):
    """Return byte-role runs and chunk starts in the selected view window.

    The maximum window length is 1 MiB.
    """
    return _keyed_payload(passphrase, key_hex, kem_key_hex,
                          lambda: tools_heap.heap_roles_result(
                              session, dump_path, allocator, view=view,
                              offset=offset, length=length, base_va=base_va,
                              max_chunks=max_chunks, regions=regions))
