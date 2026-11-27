"""Expose the analysis pipeline stages as MCP tools.

Tool defaults come from the shared analysis services.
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
        """Select candidate regions from saved variance and reference bytes.

        The default variance floor can exclude lower variance classes.
        Set ``min_variance`` when selecting those classes. Use ``order``
        to select output ordering. The inline limit keeps the highest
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
        """Check candidates at each requested capture count and write sweep reports.

        Use one verification oracle, from a script or packet capture.
        An inline configuration takes priority over a TOML file. The
        session region filter applies when omitted. Set it to ``all``
        to disable filtering.

        If ``escalate`` is set and no checkpoint proves a hit, check the
        last checkpoint without the variance floor.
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
        """Run the analysis pipeline and save its artifacts.

        Supply exactly one oracle source: a script, a built-in format
        oracle, or a packet capture. Optional stages include escalation,
        N-sweep, and plugin generation. The proven plugin template
        requires a first-party format oracle. An unavailable template
        is reported under ``emit.refusal``.

        Read the verdict source, verification count, and hit evidence
        with the verdict label.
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
