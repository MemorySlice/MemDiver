"""MCP tools: Phase 25 pipeline stage tools.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import tools_pipeline_run
# Same reason again: the pcap verification resource default is the app
# layer's constant, so the MCP spelling cannot drift from the producer's.
from memdiver.app.tools_pipeline import DEFAULT_RESOURCE_TYPE
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import HeapPolicyName, PipelineAllocatorName
# The pinned per-side neighborhood width, imported (never re-literalled) so
# the MCP surface's default cannot drift from the engine's.
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: Phase 25 pipeline stage tools."""
    _session_region_filter = ctx.session_region_filter

    # ------------------------------------------------------------------
    # Phase 25 pipeline stage tools
    # ------------------------------------------------------------------

    @mcp.tool()
    def analyze_candidates(
        dump_paths: List[str],
        classes: Optional[List[str]] = None,
        min_variance: Optional[float] = None,
        min_region: int = 16, max_region: int = 0,
        alignment: int = 8, block_size: int = 32,
        density_threshold: float = 0.5,
        entropy_window: int = 32, entropy_threshold: float = 4.5,
        order: str = "rank",
        max_returned: int = tools_pipeline.DEFAULT_MAX_RETURNED_REGIONS,
        normalize: bool = False,
        project_id: str = "",
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        force_memory: bool = False,
        heap_policy: HeapPolicyName = "annotate",
        allocator: PipelineAllocatorName = "auto",
        align_by: str = "auto",
        frames: str = "all",
        propagate: bool = False,
        entropy_from: str = "first",
    ) -> str:
        """Rank candidate regions across N dumps — NO oracle, NO capture needed.

        The one call for the exploratory question "I have N dumps of one
        process, I do not know whether there is a key or where": consensus →
        class / length / entropy / density filters → ranked candidates. Use it
        BEFORE ``brute_force`` — that tool needs an oracle or a pcap to confirm
        a hit, this one confirms nothing and is reachable without either.

        The regions come back INLINE under ``regions``, each with ``rank``,
        ``score`` and the ``score_components`` the score is the weighted sum of.
        The list is capped at ``max_returned`` best-ranked rows (0 = uncapped);
        ``num_regions`` is always the true total.

        ``classes`` names ByteClass bands ("invariant", "structural",
        "pointer", "key_candidate"). Prefer ALL THREE non-invariant bands: real
        key material is class-MIXED (a measured 48-byte TLS 1.2 secret is 22
        KEY_CANDIDATE + 18 POINTER + 8 STRUCTURAL), so a KEY_CANDIDATE-only
        query returns fragments from inside the key instead of the key. Leave
        ``min_variance`` unset — it resolves against ``classes`` so a class
        query is not silently re-narrowed by the historical 3000 floor.

        Read ``alignment`` for how the dumps were put into correspondence and
        ``warnings`` / ``diagnostics`` before trusting the numbers: an empty
        ``regions`` list is a legitimate answer and always says which gate
        emptied it. Supply ``key_file`` / ``passphrase`` / ``kem_key_file`` for
        encrypted ``.msl`` inputs.

        ``region_filter`` (``.msl`` only; a comma list of region categories
        such as ``"heap,stack"``, or a ``"regions=..."`` note) analyses through the region VIEW filter, so offsets are
        filtered-view offsets; omitted, the session's filter applies and
        ``"all"`` explicitly disables it.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.

        ``heap_policy`` controls allocator-metadata handling: "annotate" (the
        default, non-destructive) tags each candidate with the heap chunk it
        sits in (``chunk`` / ``residual`` fields) without changing the ranking;
        "mask" removes allocator metadata (chunk headers, free-list links)
        from the candidates before reduction and reports the cost under
        ``stages.heap_masked``; "user_data" keeps ONLY bytes inside chunk user
        data (freed slots kept, flagged ``heap.freed``, overlapping chunks in
        ``heap.chunks``; cost under ``stages.heap_outside_user_data``;
        @USER_DATA_ALLOCATORS@ only); "off" disables heap analysis entirely.
        ``allocator`` (@ALLOCATOR_CHOICES@) picks the heap parser; "auto" detects.

        ``align_by`` picks the consensus regime ("auto", "virtual_address",
        "module_relative", "module_offset", "file_offset"; ``alignment`` is
        the integer byte alignment). ``frames="private"`` compares only frames
        private to one member (process views of one image). ``propagate``
        appends pointer-propagated heap objects (regions gain
        ``propagation``). ``entropy_from="all"`` scores entropy over every
        member, so ranks do not depend on dump order. Defaults are unchanged.
        """
        return json.dumps(tools_pipeline.analyze_candidates(
            dump_paths=dump_paths,
            classes=classes,
            min_variance=min_variance,
            min_region=min_region,
            max_region=max_region,
            alignment=alignment,
            block_size=block_size,
            density_threshold=density_threshold,
            entropy_window=entropy_window,
            entropy_threshold=entropy_threshold,
            order=order,
            max_returned=max_returned,
            normalize=normalize,
            project_id=project_id,
            region_filter=_session_region_filter(region_filter),
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
            force=force_memory,
            heap_policy=heap_policy,
            allocator=allocator,
            align_by=align_by,
            frames=frames,
            propagate=propagate,
            entropy_from=entropy_from,
        ))

    @mcp.tool()
    def search_reduce(
        variance_path: str, reference_path: str, num_dumps: int,
        output_dir: str,
        alignment: int = 8, block_size: int = 32,
        density_threshold: float = 0.5, min_variance: float = 3000.0,
        entropy_window: int = 32, entropy_threshold: float = 4.5,
        min_region: int = 16, max_region: int = 0,
        classes: Optional[List[str]] = None,
        order: str = "offset",
        max_returned: int = tools_pipeline.DEFAULT_MAX_RETURNED_REGIONS,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        heap_policy: HeapPolicyName = "annotate",
    ) -> str:
        """Reduce consensus variance to a RANKED candidate region list.

        The regions come back inline under ``regions`` — each with ``rank``,
        ``score`` and the ``score_components`` the score is the weighted sum of
        — so this tool is usable without reading ``candidates_path`` back off
        disk. The inline list is capped at ``max_returned`` best-ranked rows (0
        = uncapped); ``regions_truncated`` says whether the cap bit and
        ``num_regions`` is always the true total.

        ``classes`` narrows to named variance bands ("key_candidate",
        "pointer", "structural", "invariant") ON TOP OF ``min_variance``, whose
        3000.0 default already excludes everything below KEY_CANDIDATE — pass
        ``min_variance=0.0`` alongside a multi-class query. ``order`` is
        "offset" or "rank". ``max_region`` mirrors ``min_region``.

        Supply ``key_file`` / ``passphrase`` / ``kem_key_file`` when the
        reference is an encrypted ``.msl``.

        ``region_filter`` (``.msl`` only) overrides the view filter the
        upstream stage recorded in its artifact; omitted, the recorded filter
        is reused so offsets stay consistent, and ``"all"`` disables it.

        ``heap_policy`` uses the heap layout persisted beside the variance
        artifact: "annotate" (default, non-destructive) tags candidates with
        their heap chunk; "mask" removes allocator metadata from the
        candidates (count under ``stages.heap_masked``); "user_data" keeps only
        chunk user-data bytes, freed slots flagged (count under
        ``stages.heap_outside_user_data``;
        @USER_DATA_ALLOCATORS@ only); "off" disables it.
        """
        return json.dumps(tools_pipeline.search_reduce(
            variance_path=variance_path,
            reference_path=reference_path,
            num_dumps=num_dumps,
            output_dir=output_dir,
            alignment=alignment,
            block_size=block_size,
            density_threshold=density_threshold,
            min_variance=min_variance,
            entropy_window=entropy_window,
            entropy_threshold=entropy_threshold,
            min_region=min_region,
            max_region=max_region,
            classes=classes,
            order=order,
            max_returned=max_returned,
            region_filter=region_filter,
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
            heap_policy=heap_policy,
        ))

    @mcp.tool()
    def brute_force(
        candidates_path: str, reference_path: str,
        output_dir: str, oracle_path: Optional[str] = None,
        oracle_config_path: Optional[str] = None,
        oracle_config: Optional[Dict[str, Any]] = None,
        pcap_path: Optional[str] = None,
        tls_client_random: Optional[str] = None,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        resource_type: str = DEFAULT_RESOURCE_TYPE,
        persist_ground_truth: bool = False,
        key_sizes: Optional[List[int]] = None, stride: int = 1,
        jobs: int = 0, exhaustive: bool = True,
        state_path: Optional[str] = None, top_k: int = 10,
        neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
        variance_threshold: Optional[float] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Iterate surviving candidates through an oracle.

        Supply exactly one oracle source: ``oracle_path`` (a BYO decryption
        oracle script) or ``pcap_path`` (a pcap/pcapng of the same TLS session,
        routed through MemDiver's first-party trusted pcap oracle to prove a
        recovered key decrypts real captured records). ``tls_client_random``
        (hex) optionally restricts pcap matching to one session.
        ``pcap_max_records`` / ``pcap_max_challenges`` size the pcap oracle's
        verification work (records per direction / total challenges); leave both
        unset to keep the defaults, and read ``inspect_pcap``'s ``caps`` +
        ``records_truncated`` to see what a capture actually loses to them.

        ``resource_type`` picks the registered verification resource (default
        ``"tls-pcap"``). Change it only when a capture holds a protocol another
        installed resource handles — the error you get on a multi-protocol
        capture names the choices, and ``inspect_pcap(detect_protocols=True)``
        lists them before you run.

        A BYO oracle's configuration comes either from ``oracle_config_path``
        (a TOML file) or inline as ``oracle_config`` (the already-parsed
        mapping), which saves writing a file for a one-shot run. The inline
        mapping wins when both are given; neither confers trust — a BYO oracle
        stays sandboxed.

        Supply ``key_file`` / ``passphrase`` / ``kem_key_file`` to brute-force
        against an *encrypted* ``.msl`` reference; ``variance_threshold`` sets
        the static-byte cutoff surfaced in the stage's preview.
        ``neighborhood_pad`` (default 64 bytes per side) is the context width
        attached to each hit and therefore baked into every emitted vol3/YARA
        artifact — leave it at the default unless you mean to change what the
        tool emits.

        ``region_filter`` (``.msl`` only) overrides the view filter the
        upstream stage recorded in its artifact; omitted, the recorded filter
        is reused so offsets stay consistent, and ``"all"`` disables it.
        """
        return json.dumps(tools_pipeline.brute_force(
            candidates_path=candidates_path,
            reference_path=reference_path,
            oracle_path=oracle_path,
            output_dir=output_dir,
            oracle_config_path=oracle_config_path,
            oracle_config=oracle_config,
            pcap_path=pcap_path,
            tls_client_random=tls_client_random,
            pcap_max_records=pcap_max_records,
            pcap_max_challenges=pcap_max_challenges,
            resource_type=resource_type,
            persist_ground_truth=persist_ground_truth,
            key_sizes=tuple(key_sizes or [32]),
            stride=stride,
            jobs=jobs,
            exhaustive=exhaustive,
            state_path=state_path,
            top_k=top_k,
            neighborhood_pad=neighborhood_pad,
            variance_threshold=variance_threshold,
            region_filter=region_filter,
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
        ))

    @mcp.tool()
    def n_sweep(
        source_paths: List[str], output_dir: str,
        n_values: List[int],
        oracle_path: Optional[str] = None,
        pcap_path: Optional[str] = None,
        tls_client_random: Optional[str] = None,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        resource_type: str = DEFAULT_RESOURCE_TYPE,
        reduce_kwargs: Optional[dict] = None,
        key_sizes: Optional[List[int]] = None,
        stride: int = 1, exhaustive: bool = True,
        oracle_config_path: Optional[str] = None,
        oracle_config: Optional[Dict[str, Any]] = None,
        escalate: bool = False,
        escalate_oracle_budget: Optional[int] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        mixed_ok: bool = False,
    ) -> str:
        """Run the N-scaling harness and emit the Plotly survivor report.

        ``mixed_ok`` allows dumps from different experiment cohorts (declared
        in each run's ``meta.json``); by default such a mix is refused with
        code ``cohort.mixed``. The result echoes the single ``cohort``.

        Supply exactly one oracle source, the same pair ``brute_force`` takes:
        ``oracle_path`` (a BYO decryption oracle script) or ``pcap_path`` (a
        pcap/pcapng of the same TLS session, routed through MemDiver's
        first-party trusted pcap oracle). The sweep re-runs whichever one it was
        given at every N. ``tls_client_random`` (hex) optionally restricts pcap
        matching to one session, and ``pcap_max_records`` /
        ``pcap_max_challenges`` size the pcap oracle's verification work.
        ``resource_type`` picks the registered verification resource (default
        ``"tls-pcap"``), the same knob ``brute_force`` takes.

        A BYO oracle's configuration comes from ``oracle_config_path`` (a TOML
        file) or inline as ``oracle_config``, exactly as for ``brute_force``;
        the inline mapping wins when both are given.

        Set ``escalate`` to run a floor-free sweep at the terminal N when no
        checkpoint found a hit; its verdict surfaces under ``escalation``.
        Supply ``key_file`` / ``passphrase`` / ``kem_key_file`` for encrypted
        ``.msl`` sources.

        ``region_filter`` (``.msl`` only; a comma list of region categories
        such as ``"heap,stack"``, or a ``"regions=..."`` note) analyses through the region VIEW filter, so offsets are
        filtered-view offsets; omitted, the session's filter applies and
        ``"all"`` explicitly disables it.
        """
        return json.dumps(tools_pipeline.n_sweep(
            source_paths=source_paths,
            oracle_path=oracle_path,
            pcap_path=pcap_path,
            tls_client_random=tls_client_random,
            pcap_max_records=pcap_max_records,
            pcap_max_challenges=pcap_max_challenges,
            resource_type=resource_type,
            output_dir=output_dir,
            n_values=n_values,
            reduce_kwargs=reduce_kwargs,
            key_sizes=tuple(key_sizes or [32]),
            stride=stride,
            exhaustive=exhaustive,
            oracle_config_path=oracle_config_path,
            oracle_config=oracle_config,
            escalate=escalate,
            escalate_oracle_budget=escalate_oracle_budget,
            region_filter=_session_region_filter(region_filter),
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
            mixed_ok=mixed_ok,
        ))

    @mcp.tool()
    def emit_plugin(
        hits_path: str, reference_path: str, name: str, output_dir: str,
        description: Optional[str] = None, hit_index: int = 0,
        variance_threshold: Optional[float] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Emit a Volatility 3 plugin from a brute-force hit's neighborhood.

        Supply ``key_file`` / ``passphrase`` / ``kem_key_file`` when the
        reference is an encrypted ``.msl``.

        ``region_filter`` (``.msl`` only) overrides the view filter the
        upstream stage recorded in its artifact; omitted, the recorded filter
        is reused so offsets stay consistent, and ``"all"`` disables it.
        """
        return json.dumps(tools_pipeline.emit_plugin(
            hits_path=hits_path,
            reference_path=reference_path,
            name=name,
            output_dir=output_dir,
            description=description,
            hit_index=hit_index,
            variance_threshold=variance_threshold,
            region_filter=region_filter,
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
        ))

    @mcp.tool()
    def pipeline_run(
        dump_paths: List[str], output_dir: str,
        oracle_path: Optional[str] = None,
        oracle_config: Optional[Dict[str, Any]] = None,
        oracle_config_path: Optional[str] = None,
        oracle_kind: Optional[str] = None,
        oracle_sample_path: Optional[str] = None,
        oracle_params: Optional[Dict[str, Any]] = None,
        pcap_path: Optional[str] = None,
        tls_client_random: Optional[str] = None,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        reduce_kwargs: Optional[Dict[str, Any]] = None,
        key_sizes: Optional[List[int]] = None, stride: int = 1, jobs: int = 0,
        exhaustive: bool = True, top_k: int = 10,
        escalate: bool = True, escalate_oracle_budget: Optional[int] = None,
        nsweep_n_values: Optional[List[int]] = None,
        emit: bool = True, emit_template: str = "anchor",
        plugin_name: str = "memdiver_plugin", hit_index: int = 0,
        variance_threshold: Optional[float] = None, min_static_ratio: float = 0.3,
        region_filter: Optional[str] = None,
        force_memory: bool = False, mixed_ok: bool = False,
    ) -> str:
        """The whole pipeline in ONE call: N dumps + one oracle -> verdict (+ plugin).

        consensus -> search_reduce -> brute_force -> escalate (after a miss) ->
        [n_sweep when ``nsweep_n_values``] -> emit_plugin, written to ``output_dir``
        (the web pipeline's stages and artifacts). Exactly one oracle:
        ``oracle_path`` (+ ``oracle_config`` / ``oracle_config_path``), a
        first-party format oracle ``oracle_kind`` (+ ``oracle_sample_path`` /
        ``oracle_params``; see ``format_oracles``), or ``pcap_path``.
        ``emit_template="proven"`` (format oracles only, else a named refusal in
        ``emit.refusal``) emits a plugin that proves the key itself.
        Read ``verdict_label`` (Recovered / Floor too high / Absent / Inconclusive,
        or null), ``verdict_source``, ``verified_count``, ``hits``, ``plugin_path``
        and ``emit``. Seconds to minutes.
        """
        return json.dumps(tools_pipeline_run.pipeline_run(
            dump_paths=dump_paths, output_dir=output_dir,
            oracle_path=oracle_path, oracle_config=oracle_config,
            oracle_config_path=oracle_config_path, oracle_kind=oracle_kind,
            oracle_sample_path=oracle_sample_path, oracle_params=oracle_params,
            pcap_path=pcap_path, tls_client_random=tls_client_random,
            pcap_max_records=pcap_max_records, pcap_max_challenges=pcap_max_challenges,
            reduce_kwargs=reduce_kwargs, key_sizes=tuple(key_sizes or (32,)),
            stride=stride, jobs=jobs, exhaustive=exhaustive, top_k=top_k,
            escalate=escalate, escalate_oracle_budget=escalate_oracle_budget,
            nsweep_n_values=nsweep_n_values, emit=emit, emit_template=emit_template,
            plugin_name=plugin_name, hit_index=hit_index,
            variance_threshold=variance_threshold, min_static_ratio=min_static_ratio,
            region_filter=region_filter, force_memory=force_memory, mixed_ok=mixed_ok,
        ))
