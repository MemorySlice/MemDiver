"""MCP tools: consensus origination tools.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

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
    """Register the MCP tools for: consensus origination tools."""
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
        """Build a per-byte consensus variance vector; writes variance.npy.

        ``mixed_ok`` allows dumps from different experiment cohorts (declared
        in each run's ``meta.json``); by default such a mix is refused with
        code ``cohort.mixed``. The result echoes the single ``cohort``.

        ``group_by="cohort"`` builds one consensus per cohort (under
        ``output_dir/<cohort>``) and returns ``{"cohorts": [...], "skipped":
        [...]}`` instead of one result.

        Originates the MCP pipeline: the returned ``variance_path`` +
        ``num_dumps`` + ``reference_path`` feed straight into ``search_reduce``.

        ``region_filter`` (``.msl`` only; a comma list of region categories
        such as ``"heap,stack"``, or a ``"regions=..."`` note) analyses through the region VIEW filter, so offsets are
        filtered-view offsets; omitted, the session's filter applies and
        ``"all"`` explicitly disables it.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.

        ``allocator`` (@ALLOCATOR_CHOICES@) drives the non-destructive heap-role
        annotation (reported under ``heap``); "auto" detects the allocator and
        "off" disables heap analysis.

        ``align_by`` (alignment regime: "auto", "virtual_address",
        "module_relative", "module_offset", "file_offset"), ``frames``
        ("all" or "private": only frames private to one member of a set of
        process views of one image) and ``propagate`` (append
        pointer-propagated heap objects) mirror ``analyze_candidates``. When
        any is non-default it is echoed and ``slab_layout_path`` names the
        slab-to-VA layout (null for a flat build) so hit offsets map to VAs.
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
        """Read ONE window in EVERY dump at the address the consensus aligned.

        ``mixed_ok`` allows dumps from different experiment cohorts (declared
        in each run's ``meta.json``); by default such a mix is refused with
        code ``cohort.mixed``. The result echoes the single ``cohort``.

        The agent-facing form of the N-dump differential view. Every returned
        ``dumps[d].bytes`` is already in WINDOW coordinates — byte ``i`` of
        each dump is the byte that dump holds at the address put in
        correspondence with the anchor's byte at ``offset + i``, and
        ``classes[i]`` is that correspondence's ByteClass (``-1`` where there
        is none). Do NOT apply ``segments[].dumps[].va``/``offset``: those are
        provenance, and under module-offset alignment two adjacent pages can
        carry different relocation deltas.

        ``key_material_by_path`` is ``{dump_path: {key_file|passphrase|
        kem_key_file}}`` — per dump, because a corpus routinely mixes plaintext
        captures with containers encrypted under different keys.

        ``region_filter`` (``.msl`` only; a comma list of region categories
        such as ``"heap,stack"``, or a ``"regions=..."`` note) analyses through the region VIEW filter, so offsets are
        filtered-view offsets; omitted, the session's filter applies and
        ``"all"`` explicitly disables it.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.

        ``allocator`` (@ALLOCATOR_CHOICES@) drives the non-destructive heap-role
        annotation the window's ``heap_roles`` are read from; "off" omits them.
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
        """List EVERY occurrence of a consensus class, paginated and jumpable.

        ``mixed_ok`` allows dumps from different experiment cohorts (declared
        in each run's ``meta.json``); by default such a mix is refused with
        code ``cohort.mixed``. The result echoes the single ``cohort``.

        The complement of ``aligned_window``: that tool answers "what is at
        this offset in all N dumps", this one answers "where are all the
        offsets worth looking at". Each row carries its slab coordinates, its
        label, its per-class byte mix, and — when ``anchor_path`` is given —
        the NAVIGABLE OFFSET in that dump's ``anchor_view``, so the next call
        can be ``read_hex`` / ``aligned_window`` at that offset with no
        coordinate arithmetic of your own. ``-1`` means "not addressable in
        that view"; the envelope's ``anchor.jumpable`` says so for the page.

        OMIT ``classes`` unless you know better. The default is the
        NON-INVARIANT UNION (structural + pointer + key_candidate), because
        real key material is class-MIXED: a measured 48-byte TLS 1.2 secret is
        22 KEY_CANDIDATE + 18 POINTER + 8 STRUCTURAL bytes, so
        ``classes=["key_candidate"]`` does not return that secret — it shatters
        it into 3-byte shards that ``min_length`` then discards.
        ``"non_invariant"`` names the union explicitly.

        ``sort`` is ``"offset"`` (address order), ``"length_desc"`` (longest
        first) or ``"length_asc"`` — the length orders answer "show me the
        biggest key candidates first" without walking the whole list.

        Page with the CURSOR, not a page number: pass the previous response's
        ``next_after`` as ``after``. Its unit follows ``sort`` (aligned-space
        offset vs rank), so treat it as opaque and never compute with it. ``total`` sizes the whole result set and
        ``counts`` is the whole-build class histogram.

        ``key_material_by_path`` is ``{dump_path: {key_file|passphrase|
        kem_key_file}}`` — per dump, because a corpus routinely mixes plaintext
        captures with containers encrypted under different keys.

        ``region_filter`` (``.msl`` only; a comma list of region categories
        such as ``"heap,stack"``, or a ``"regions=..."`` note) analyses through the region VIEW filter, so offsets are
        filtered-view offsets; omitted, the session's filter applies and
        ``"all"`` explicitly disables it.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.

        ``allocator`` (@ALLOCATOR_CHOICES@) drives the non-destructive heap-role
        annotation (reported under ``heap``); "auto" detects the allocator and
        "off" disables heap analysis.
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
        """Check an 8-byte little-endian reference using selectors from consensus_reference_rows, treating gaps as unobserved.

        Use the build_id and row slab offsets from consensus_reference_rows and
        repeat the ordered dump list and build options. Interior offsets are
        compared against the first member. Cite the per-member status and
        observed/total coverage. Unobserved means the entire field could not be
        read. A readable reference into the expected row can still have
        expected_target_offset_unavailable when the first member did not
        establish that offset. These cases leave offset agreement unresolved.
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
        """Consensus keyed by DELTA from each dump's own anchor (e.g. the key).

        Key-log mode (instead of typing per-dump hex): pass ``dump_paths`` and
        ``keylog`` = ``{"path": shared NSS key log}`` | ``{"text": content}`` |
        ``{"per_dump": {dump_path: keylog_path}}``. Each dump is anchored on the
        session whose ``anchor_label`` secret occurs in it (default
        ``CLIENT_TRAFFIC_SECRET_0``, else the TLS 1.2 ``CLIENT_RANDOM`` master
        secret); ``related_labels`` defaults to the session's other labels.
        The result adds ``keylog_resolution`` and ``suggested_meanings``.

        ``mixed_ok`` allows dumps from different experiment cohorts (declared
        in each run's ``meta.json``); by default such a mix is refused with
        code ``cohort.mixed``. The result echoes the single ``cohort``.

        Flat consensus compares the same address in every dump, which is wrong
        around heap objects the allocator placed differently per run. Here each
        dump contributes ``[anchor+delta_start, +length)`` around ITS OWN anchor.

        Pass exactly one of ``anchors`` (``[{"dump_path", "va"}]``, or
        ``{"dump_path", "offset"}`` for raw files) or ``needles``
        (``{dump_path: hex}``; every occurrence is an alternative and
        ``occurrence`` picks the k-th per dump). Dumps lacking that occurrence
        are listed under ``unanchored``; ``alternatives`` counts occurrences.
        Bytes a dump never captured are never zeros: a delta captured in fewer
        than ``min_instances`` (default: all) is ``undetermined``.
        ``include_bytes`` adds per-delta ``classes`` and ``reference_hex``
        (anchor 0's window; uncaptured bytes are ``??``).
        """
        return json.dumps(tools_consensus.anchor_consensus_result(
            _session, anchors=anchors, needles=needles, occurrence=occurrence,
            delta_start=delta_start, length=length, min_instances=min_instances,
            include_bytes=include_bytes, mixed_ok=mixed_ok, dump_paths=dump_paths,
            keylog=keylog, anchor_label=anchor_label, related_labels=related_labels,
        ).payload)
