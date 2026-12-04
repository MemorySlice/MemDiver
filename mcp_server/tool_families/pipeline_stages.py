"""Expose the analysis pipeline stages as MCP tools.

Tool defaults come from the shared analysis services.
"""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import (goheap_reduce, tools_emit_scudo, tools_pipeline_android,
                          tools_pipeline_run, tools_pipeline_windows)
# Same reason again: the pcap verification resource default is the app
# layer's constant, so the MCP spelling cannot drift from the producer's.
from memdiver.app.tools_pipeline import DEFAULT_RESOURCE_TYPE
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import (
    DEFAULT_CANDIDATE_ORDER,
    DEFAULT_ESCALATE,
    CandidateOrderName,
    GoHeapAllocatorName,
    HeapPolicyName,
    PipelineAllocatorName,
    PipelineMethodName,
    ScudoAllocatorName,
    WinHeapAllocatorName,
)
# The pinned per-side neighborhood width, imported (never re-literalled) so
# the MCP surface's default cannot drift from the engine's.
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register analysis pipeline tools on this MCP server."""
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
        order: CandidateOrderName = DEFAULT_CANDIDATE_ORDER,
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
        """Rank candidate regions across captures without an oracle.

        Set classes to choose variance bands and use ``min_variance`` to
        override the default floor for those bands. Results include scores,
        component scores, and alignment evidence. The inline limit keeps the
        highest-ranked rows. ``num_regions`` counts all selected regions.

        The allocator (@ALLOCATOR_CHOICES@) controls heap annotation.
        ``annotate`` adds chunk context, ``mask`` filters metadata,
        and ``user_data`` keeps user data, freed payload, and mixed roles
        (@USER_DATA_ALLOCATORS@). ``off`` skips heap analysis.

        Use ``align_by`` for capture correspondence and ``alignment`` for
        byte alignment. Private frames require process views of one image.
        Set ``entropy_from="all"`` to use each member's bytes to score
        entropy. These rows identify candidates for verification.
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
        density_threshold: float = 0.5, min_variance: Optional[float] = None,
        entropy_window: int = 32, entropy_threshold: float = 4.5,
        min_region: int = 16, max_region: int = 0,
        classes: Optional[List[str]] = None,
        order: CandidateOrderName = DEFAULT_CANDIDATE_ORDER,
        max_returned: int = tools_pipeline.DEFAULT_MAX_RETURNED_REGIONS,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        heap_policy: HeapPolicyName = "annotate",
    ) -> str:
        """Select candidate regions from saved variance and reference bytes.

        Without ``min_variance`` the floor scales with ``num_dumps`` (0 for
        N<=5 up to 2500 for N>=50), or is 0 when ``classes`` are named; the
        result reports ``min_variance_effective`` and ``min_variance_source``.
        ``order``
        defaults to ``rank`` (floor kept, strongest first); ``offset`` keeps
        the floor in offset order and ``variance`` drops it. The inline limit keeps the highest
        ranks. The saved candidate artifact contains all selected regions.

        Use the saved region filter unless a filter is supplied. The
        ``annotate`` and ``mask`` policies use the saved heap role data.
        The ``user_data`` policy is available with @USER_DATA_ALLOCATORS@.
        ``off`` skips heap analysis.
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
        expected_keys: Optional[int] = None,
        screen_fallback_budget: Optional[int] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Check saved candidate regions with a verification oracle.

        Supply exactly one source, ``oracle_path`` or ``pcap_path``.
        Inline oracle configuration takes priority over TOML. For a
        packet capture, select the resource and any session or work
        limits.

        Supply key material for an encrypted reference. A region filter
        overrides the saved filter. The selected view determines offsets.
        Set ``neighborhood_pad`` to control the context saved with a hit.
        A memory-proof format oracle screens windows first; when the sweep
        proves fewer distinct keys than ``expected_keys`` (none, when unset)
        the dropped windows are re-tested unscreened within
        ``screen_fallback_budget`` oracle calls (default 8).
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
            expected_keys=expected_keys,
            screen_fallback_budget=screen_fallback_budget,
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
        escalate: bool = DEFAULT_ESCALATE,
        escalate_oracle_budget: Optional[int] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        mixed_ok: bool = False,
    ) -> str:
        """Check candidates at each requested capture count and write sweep reports.

        Use one verification oracle, from a script or packet capture.
        An inline configuration takes priority over a TOML file. The
        session region filter applies when omitted. Set it to ``all``
        to disable filtering.

        Escalation is on by default (``escalate=False`` turns it off): if
        no checkpoint proves a hit, check the last checkpoint without the
        variance floor.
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
    def emit_plugin_scudo(
        dump_paths: List[str], hits_path: str, candidates_path: str, output_dir: str,
        name: str = "memdiver_plugin", description: Optional[str] = None,
        oracle_path: Optional[str] = None,
        oracle_config: Optional[Dict[str, Any]] = None,
        oracle_config_path: Optional[str] = None,
        pcap_path: Optional[str] = None,
        test_pcaps: Optional[List[Optional[str]]] = None,
        resource_type: str = DEFAULT_RESOURCE_TYPE,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        test: bool = True, mask: bool = True,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Emit and test the Volatility 3 plugin of a finished Scudo run.

        ``dump_paths``: the run's dumps, the reference (the dump ``hits_path``
        and ``candidates_path`` describe) first. The plugin finds each key by its
        Scudo block header and offset and proves it from memory alone, with no
        capture at run time. The test pass runs it on every dump and checks
        each candidate with that dump's oracle: ``oracle_path`` (every dump) or
        ``pcap_path`` (the reference); ``test_pcaps`` gives one capture or null
        per dump (default: the capture with the dump's stem). ``test.pcap_only``
        counts keys the oracle proved and the plugin could not prove from
        memory; ``test.memory_only`` keys the plugin proved and the oracle
        could not check. No key byte is in the result.
        """
        return json.dumps(tools_emit_scudo.emit_plugin_scudo(
            dump_paths=dump_paths, hits_path=hits_path, candidates_path=candidates_path,
            output_dir=output_dir, name=name, description=description,
            oracle_path=oracle_path, oracle_config=oracle_config,
            oracle_config_path=oracle_config_path, pcap_path=pcap_path,
            test_pcaps=test_pcaps, resource_type=resource_type,
            pcap_max_records=pcap_max_records, pcap_max_challenges=pcap_max_challenges,
            test=test, mask=mask, key_file=key_file, passphrase=passphrase,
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
        oracle_samples: Optional[List[Optional[str]]] = None,
        pcap_path: Optional[str] = None,
        tls_client_random: Optional[str] = None,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        reduce_kwargs: Optional[Dict[str, Any]] = None,
        key_sizes: Optional[List[int]] = None, stride: int = 1, jobs: int = 0,
        exhaustive: bool = True, top_k: int = 10,
        escalate: Optional[bool] = None, escalate_oracle_budget: Optional[int] = None,
        expected_keys: Optional[int] = None,
        nsweep_n_values: Optional[List[int]] = None,
        emit: Optional[bool] = None, emit_template: str = "auto",
        plugin_name: str = "memdiver_plugin", hit_index: int = 0,
        variance_threshold: Optional[float] = None, min_static_ratio: float = 0.3,
        emit_test_pcaps: Optional[List[Optional[str]]] = None,
        region_filter: Optional[str] = None,
        force_memory: bool = False, mixed_ok: bool = False,
        method: PipelineMethodName = "auto",
        heap_allocator: WinHeapAllocatorName = "auto",
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Run the analysis pipeline and save its artifacts.

        Supply exactly one oracle source: a script, a built-in format
        oracle, or a packet capture. Optional stages include escalation,
        N-sweep, and plugin generation. ``emit_template="auto"`` (default)
        emits the proven plugin (format oracle inside, one key per dump) when
        the run allows it, else the anchor plugin with the reason under
        ``emit.fallback`` and in ``warnings``; ``"proven"`` reports an
        unavailable plugin under ``emit.refusal``; ``"anchor"`` never embeds an
        oracle. ``oracle_samples`` (one path or null per dump, format oracles
        only) gives each dump its own sample; ``emit.keys`` names the proof
        each dump's key got.

        Left unset, escalation and the plugin (``emit``) are on for the
        positional method (``escalate=False`` / ``emit=False`` turn them off).
        Escalation sweeps the floor-free candidates when brute force verifies no key,
        or fewer distinct keys than ``expected_keys`` (a minimum: at least
        that many keys), and merges EVERY additional key it verifies into
        the hits, not just the missing count. The reduce order defaults to ``rank``; pass
        ``reduce_kwargs={"order": ...}`` to choose ``offset`` or ``variance``.

        Read the verdict source, verification count, and hit evidence
        with the verdict label. Fewer keys than ``expected_keys`` keep the
        verdict but set ``keys_short`` and add a ``pipeline.keys_short``
        entry to ``warnings``; an escalation that adds implausibly many keys
        adds ``pipeline.escalation_many_keys`` (cap it with
        ``escalate_oracle_budget``).

        ``method="windows_heap"`` reduces Windows process dumps by heap block
        (first dump = reference; ``heap_allocator`` hints the parser),
        ``method="go_heap"`` Go process dumps by heap slot and
        ``method="scudo"`` Android Scudo process dumps by heap chunk, instead
        of a positional consensus: they refuse N-sweep, region filter, reduce
        knobs and an explicit ``escalate=true`` (the REST refusal codes and
        messages). Windows and Go heap also refuse ``emit=true`` and plugin
        options. ``method="scudo"`` with ``emit=true`` emits its own plugin
        (Scudo block header + key offset, keys proven from memory alone), tested
        on every dump with that dump's oracle: ``emit_test_pcaps`` gives one
        capture or null per dump (default: the capture with the dump's stem);
        ``emit.test`` holds the counts. Unset, a heap method runs without
        escalation or a plugin. ``method="auto"`` (the default) picks the
        method from the dumps (positional whenever a positional-only option is
        given; a plugin request alone keeps a detected Scudo cohort); the result's ``method_effective`` / ``method_source`` /
        ``method_reason`` say which and why (``method_reason_code`` /
        ``method_reason_params``: the reason, structured), and ``suggest_pipeline_method``
        shows the choice without running.

        ``key_file`` / ``passphrase`` / ``kem_key_file`` decrypt an encrypted
        ``.msl`` cohort (method probe, reduction, brute force, N-sweep, proven
        plugin); without them such a cohort is refused as
        ``encrypted_dump_locked``. No secret is echoed in the result.
        """
        return json.dumps(tools_pipeline_run.pipeline_run(
            dump_paths=dump_paths, output_dir=output_dir,
            oracle_path=oracle_path, oracle_config=oracle_config,
            oracle_config_path=oracle_config_path, oracle_kind=oracle_kind,
            oracle_sample_path=oracle_sample_path, oracle_params=oracle_params,
            oracle_samples=oracle_samples,
            pcap_path=pcap_path, tls_client_random=tls_client_random,
            pcap_max_records=pcap_max_records, pcap_max_challenges=pcap_max_challenges,
            reduce_kwargs=reduce_kwargs, key_sizes=tuple(key_sizes or (32,)),
            stride=stride, jobs=jobs, exhaustive=exhaustive, top_k=top_k,
            escalate=escalate, escalate_oracle_budget=escalate_oracle_budget,
            expected_keys=expected_keys,
            nsweep_n_values=nsweep_n_values, emit=emit, emit_template=emit_template,
            plugin_name=plugin_name, hit_index=hit_index,
            variance_threshold=variance_threshold, min_static_ratio=min_static_ratio,
            emit_test_pcaps=emit_test_pcaps,
            region_filter=region_filter, force_memory=force_memory, mixed_ok=mixed_ok,
            method=method, heap_allocator=heap_allocator,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        ))

    @mcp.tool()
    def search_reduce_windows_heap(
        dump_paths: List[str], reference_path: str, output_dir: str,
        key_sizes: Optional[List[int]] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        allocator: WinHeapAllocatorName = "auto",
        mixed_ok: bool = False,
        force_memory: Optional[bool] = None,
    ) -> str:
        """Reduce Windows process dumps to brute-force candidates by heap block.

        Heaps of separately started processes do not co-locate, so blocks of
        the segment / NT heap are paired by signature and pointer-masked
        content across ``dump_paths`` (>= 2 native ``.msl``), and every block
        of ``reference_path`` (one of them) gets a verdict. The kept blocks are
        written as ``output_dir/candidates.json`` in the reference's ``vas``
        view -- the file ``brute_force`` reads with that reference. The result
        carries the verdict ``funnel``, ``opaque`` (undecoded heap areas) and
        ``diagnostics``. ``allocator`` hints the parser (auto / segment_heap /
        nt_heap). ``force_memory`` None skips the memory-budget check.
        """
        return json.dumps(tools_pipeline_windows.search_reduce_windows_heap(
            dump_paths=dump_paths, reference_path=reference_path,
            output_dir=output_dir, key_sizes=tuple(key_sizes or (32,)),
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            allocator=allocator, mixed_ok=mixed_ok, force_memory=force_memory,
        ))

    @mcp.tool()
    def search_reduce_go_heap(
        dump_paths: List[str], reference_path: str, output_dir: str,
        key_sizes: Optional[List[int]] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        allocator: GoHeapAllocatorName = "auto",
        mixed_ok: bool = False,
        force_memory: Optional[bool] = None,
    ) -> str:
        """Reduce Go process dumps to brute-force candidates by heap slot.

        Objects of separately started Go processes do not co-locate, so Go
        heap slots (live and freed) are paired across ``dump_paths`` (>= 2
        native ``.msl``) by span, then by anchor label, then by block
        signature; the reduce gates run over the reference's kept slots. The
        surviving ranges of ``reference_path`` (one of the dumps) are written
        as ``output_dir/candidates.json`` in its ``vas`` view -- the file
        ``brute_force`` reads with that reference. The result carries the
        verdict ``funnel``, the ``go_heap`` pairing report, the ``reduce``
        counts and ``diagnostics``. ``allocator`` is auto / golang.
        ``force_memory`` None skips the memory-budget check.
        """
        return json.dumps(goheap_reduce.search_reduce_go_heap(
            dump_paths=dump_paths, reference_path=reference_path,
            output_dir=output_dir, key_sizes=tuple(key_sizes or (32,)),
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            allocator=allocator, mixed_ok=mixed_ok, force_memory=force_memory,
        ))

    @mcp.tool()
    def search_reduce_scudo(
        dump_paths: List[str], reference_path: str, output_dir: str,
        key_sizes: Optional[List[int]] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        allocator: ScudoAllocatorName = "auto",
        mixed_ok: bool = False,
        force_memory: Optional[bool] = None,
        window_refine: bool = True,
        entropy_filter: bool = True,
    ) -> str:
        """Reduce Android Scudo process dumps to brute-force candidates by heap chunk.

        Scudo re-places every chunk each run, so primary chunks are paired
        across ``dump_paths`` (>= 2 native ``.msl``) by signature and
        pointer-masked content, and every chunk of ``reference_path`` (one of
        them) gets a verdict. The kept chunks, cut down by window refinement
        to the windows of ``key_sizes`` that can hold a per-run key, are
        written as ``output_dir/candidates.json`` in the reference's ``vas``
        view -- the file ``brute_force`` reads with that reference and the same
        ``key_sizes``. The result carries the verdict ``funnel``, the
        ``refinement`` and ``diagnostics``. ``allocator`` ``auto`` requires
        the reference heap to be detected as Scudo, ``scudo`` forces the path.
        ``force_memory`` None skips the memory-budget check.
        ``window_refine`` False writes every kept chunk whole (then any key
        size can be brute-forced); ``entropy_filter`` False refines by word
        novelty alone, at about 15x the windows.
        """
        return json.dumps(tools_pipeline_android.search_reduce_android(
            dump_paths=dump_paths, reference_path=reference_path,
            output_dir=output_dir, key_sizes=tuple(key_sizes or (32,)),
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            allocator=allocator, mixed_ok=mixed_ok, force_memory=force_memory,
            window_refine=window_refine, entropy_filter=entropy_filter,
        ))

    @mcp.tool()
    def suggest_pipeline_method(
        dump_paths: List[str], key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Show the method ``pipeline_run(method="auto")`` picks for these dumps.

        ``windows_heap`` when every dump (>= 2) is a native ``.msl`` of a
        Windows process whose segment / NT heap parses with at least one
        block; ``go_heap`` for a Go process cohort whose reference has a
        validated Go heap and readable runtime metadata; ``scudo`` for a
        readable cohort whose dumps all name an ``[anon:scudo:primary]``
        mapping and whose reference heap is detected as Scudo; otherwise
        ``positional``. Returns ``method``, ``reason`` (English),
        ``reason_code`` / ``reason_params`` (structured) and a per-dump probe.
        Read-only and informational. ``key_file`` / ``passphrase`` /
        ``kem_key_file`` decrypt an encrypted ``.msl`` cohort (``pipeline_run``'s
        inputs), so the hint names the keyed run's method instead of
        ``positional`` (``method.encrypted``).
        """
        return json.dumps(tools_pipeline_windows.suggest_pipeline_method(
            dump_paths, key_file=key_file, passphrase=passphrase,
            kem_key_file=kem_key_file))
