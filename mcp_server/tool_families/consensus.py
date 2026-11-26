"""Register MCP tools that compare aligned captures and inspect the result."""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import tools_consensus
# Same reason: the region page size an agent sees advertised must be the
# one the producer actually serves.
from memdiver.app.tools_consensus import DEFAULT_REGIONS_PER_PAGE
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import PipelineAllocatorName

from .. import tools_pipeline
from ..server import _resolve_key_material_by_path
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register consensus tools with the current session."""
    _session = ctx.session
    _session_region_filter = ctx.session_region_filter

    # ------------------------------------------------------------------
    # Pipeline origination + export breadth tools
    # ------------------------------------------------------------------

    @mcp.tool()
    def consensus(
        dump_paths: List[str], output_dir: str, normalize: bool = False,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        force_memory: bool = False,
        allocator: PipelineAllocatorName = "auto",
        mixed_ok: bool = False,
        group_by: Optional[str] = None,
        align_by: str = "auto",
        frames: str = "all",
        propagate: bool = False,
    ) -> str:
        """Build a per-byte consensus vector and save its variance and reference.

        By default, declared cohorts must agree. Use ``mixed_ok`` to combine
        cohorts or ``group_by="cohort"`` to build each one separately.
        Supply an alignment method if the automatic choice is unsuitable.
        Private-frame selection applies to process views of one image.
        Enable propagation to compare additional objects using pointer evidence.

        The session region filter applies when omitted. Set it to ``all``
        to disable filtering. The allocator (@ALLOCATOR_CHOICES@) controls
        heap annotation. Check the slab layout for original addresses.
        An over-budget build requires ``force_memory``.
        """
        return json.dumps(tools_pipeline.consensus(
            dump_paths=dump_paths, output_dir=output_dir, normalize=normalize,
            region_filter=_session_region_filter(region_filter),
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            force=force_memory, allocator=allocator,
            mixed_ok=mixed_ok, group_by=group_by,
            align_by=align_by, frames=frames, propagate=propagate,
        ))

    @mcp.tool()
    def aligned_window(
        dump_paths: List[str],
        anchor_path: Optional[str] = None,
        anchor_view: str = "va",
        offset: int = 0,
        slab_offset: Optional[int] = None,
        length: int = 1024,
        normalize: bool = False,
        classify: bool = True,
        include_bytes: bool = True,
        region_filter: Optional[str] = None,
        key_material_by_path: Optional[dict] = None,
        force_memory: bool = False,
        allocator: PipelineAllocatorName = "auto",
        mixed_ok: bool = False,
    ) -> str:
        """Read corresponding bytes in one aligned window across the captures.

        Use an anchor path and view offset or a slab offset to select the
        window. Returned bytes and classes use window coordinates. A class
        of -1 marks a position without correspondence. Segment locations
        give the original source positions.

        Supply per-capture key material if needed. The session region
        filter applies when omitted. Set it to ``all`` to disable filtering.
        The allocator (@ALLOCATOR_CHOICES@) controls the heap overlay.
        """
        return json.dumps(tools_consensus.aligned_window_result(
            _session, dump_paths=dump_paths, anchor_path=anchor_path,
            anchor_view=anchor_view, offset=offset, slab_offset=slab_offset,
            length=length, normalize=normalize, classify=classify,
            include_bytes=include_bytes,
            region_filter=_session_region_filter(region_filter),
            key_material_by_path=_resolve_key_material_by_path(key_material_by_path),
            force=force_memory, allocator=allocator, mixed_ok=mixed_ok,
        ).payload)

    @mcp.tool()
    def consensus_regions(
        dump_paths: List[str],
        classes: Optional[List[str]] = None,
        min_length: int = 8,
        max_length: int = 0,
        sort: str = "offset",
        after: int = -1,
        limit: int = DEFAULT_REGIONS_PER_PAGE,
        anchor_path: Optional[str] = None,
        anchor_view: str = "va",
        include_anchor_offsets: bool = True,
        normalize: bool = False,
        region_filter: Optional[str] = None,
        key_material_by_path: Optional[dict] = None,
        force_memory: bool = False,
        allocator: PipelineAllocatorName = "auto",
        mixed_ok: bool = False,
    ) -> str:
        """List ranges in the selected consensus classes.

        The default class selection is the non-invariant union of structural,
        pointer, and candidate bytes. Results include slab positions and
        can include offsets in an anchor view. An offset of -1 means the
        range cannot be opened at an offset in that view.

        Keep the same sort order between requests and pass ``next_after`` as
        the next cursor. The class counts cover the whole build. The
        allocator (@ALLOCATOR_CHOICES@) controls heap annotation.
        """
        return json.dumps(tools_consensus.class_regions_result(
            _session, dump_paths=dump_paths, classes=classes,
            min_length=min_length, max_length=max_length, sort=sort, after=after,
            limit=limit, anchor_path=anchor_path, anchor_view=anchor_view,
            include_anchor_offsets=include_anchor_offsets, normalize=normalize,
            region_filter=_session_region_filter(region_filter),
            key_material_by_path=_resolve_key_material_by_path(key_material_by_path),
            force=force_memory, allocator=allocator, mixed_ok=mixed_ok,
        ).payload)

    @mcp.tool()
    def consensus_reference_rows(
        dump_paths: List[str],
        after: int = -1,
        limit: int = 100,
        normalize: bool = False,
        region_filter: Optional[str] = None,
        key_material_by_path: Optional[dict] = None,
        force_memory: bool = False,
        allocator: PipelineAllocatorName = "auto",
        mixed_ok: bool = False,
        align_by: str = "auto",
        frames: str = "all",
        propagate: bool = False,
    ) -> dict:
        """List allocator-backed rows and the build_id for consensus_reference_check.

        Enable propagate with a VA alignment such as module_relative and keep
        the dumps in reference-first order. Select the
        source and expected target by slab_offset from these rows, then pass the
        build_id, selectors, field byte offset, same ordered dumps and build
        options to consensus_reference_check. Page with next_after until null.
        Coordinates identify where each paired object can be inspected.
        """
        from memdiver.app.tools_consensus_reference import reference_rows_result

        return reference_rows_result(
            dump_paths=dump_paths, after=after, limit=limit,
            normalize=normalize, region_filter=_session_region_filter(region_filter),
            key_material_by_path=_resolve_key_material_by_path(key_material_by_path),
            force=force_memory, allocator=allocator, mixed_ok=mixed_ok,
            align_by=align_by, frames=frames, propagate=propagate,
        )

    @mcp.tool()
    def consensus_reference_check(
        dump_paths: List[str],
        build_id: str,
        source_row: int,
        byte_offset: int,
        target_row: int,
        normalize: bool = False,
        region_filter: Optional[str] = None,
        key_material_by_path: Optional[dict] = None,
        force_memory: bool = False,
        allocator: PipelineAllocatorName = "auto",
        mixed_ok: bool = False,
        align_by: str = "auto",
        frames: str = "all",
        propagate: bool = False,
    ) -> dict:
        """Compare an 8-byte little-endian reference across the selected rows.

        Reuse the build ID, slab row offsets, ordered captures, and options
        from the row list. Compare interior target offsets to the first
        member's observed offset. Unreadable fields and unavailable
        reference offsets have separate statuses.
        """
        from memdiver.app.tools_consensus_reference import reference_check_result

        return reference_check_result(
            dump_paths=dump_paths, build_id=build_id, source_row=source_row, byte_offset=byte_offset,
            target_row=target_row,
            normalize=normalize, region_filter=_session_region_filter(region_filter),
            key_material_by_path=_resolve_key_material_by_path(key_material_by_path),
            force=force_memory, allocator=allocator, mixed_ok=mixed_ok,
            align_by=align_by, frames=frames, propagate=propagate,
        )

    @mcp.tool()
    def anchor_consensus(
        anchors: Optional[List[Dict[str, Any]]] = None,
        needles: Optional[Dict[str, str]] = None,
        occurrence: int = 0,
        delta_start: int = -256,
        length: int = 768,
        min_instances: Optional[int] = None,
        include_bytes: bool = False,
        mixed_ok: bool = False,
        dump_paths: Optional[List[str]] = None,
        keylog: Optional[Dict[str, Any]] = None,
        anchor_label: Optional[str] = None,
        related_labels: Optional[List[str]] = None,
    ) -> str:
        """Compare windows at the same relative offset from each capture's own anchor.

        Use one anchor input: explicit locations, per-capture byte needles,
        or a key log. Choose among repeated needle matches with
        ``occurrence``. Captures without that occurrence are unanchored.

        A position with fewer than ``min_instances`` readable bytes across
        captures is undetermined. The default requires all anchored
        instances. Set ``include_bytes`` for per-position classes and bytes
        from the first anchor window. Unavailable reference bytes use
        ``??``.
        """
        return json.dumps(tools_consensus.anchor_consensus_result(
            _session, anchors=anchors, needles=needles, occurrence=occurrence,
            delta_start=delta_start, length=length, min_instances=min_instances,
            include_bytes=include_bytes, mixed_ok=mixed_ok, dump_paths=dump_paths,
            keylog=keylog, anchor_label=anchor_label, related_labels=related_labels,
        ).payload)
