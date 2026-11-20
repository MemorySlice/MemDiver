"""``memdiver pipeline run``: the whole differential pipeline in one command.

Thin adapter over :func:`memdiver.app.tools_pipeline_run.pipeline_run` (the
producer behind the MCP ``pipeline_run`` tool and the web pipeline's stage
composition). N dumps (files or folders) + exactly one oracle (``--oracle``
script, ``--oracle-kind`` format oracle, or ``--pcap``) -> consensus ->
search-reduce -> brute-force -> escalate -> emit. Prints the payload as JSON
(stdout, or ``-o FILE``) and a verdict line on stderr. Exit code: 0 Recovered /
Floor too high, 2 Absent, 3 Inconclusive or no verdict.
"""

import argparse
import sys
from typing import Any, Dict

from ._shared import add_force_memory_argument, add_mixed_ok_argument, emit, output_parent_parser

_REDUCE_FLAGS = (("alignment", int), ("block_size", int), ("density_threshold", float),
                 ("min_variance", float), ("entropy_window", int),
                 ("entropy_threshold", float), ("min_region", int))


def add_pipeline_parser(sub) -> None:
    """Register the ``pipeline <action>`` group (one action: ``run``)."""
    from .vol3 import _key_value

    group = sub.add_parser("pipeline", help="The differential pipeline in one command")
    actions = group.add_subparsers(dest="pipeline_action")
    run = actions.add_parser(
        "run", parents=[output_parent_parser()],
        help="N dumps + one oracle -> consensus -> reduce -> brute force -> "
             "escalate -> plugin, with one verdict",
        description="Runs the web pipeline's stages inline into --output-dir and "
                    "prints the run summary with its verdict (Recovered / Floor too "
                    "high / Absent / Inconclusive). Exit 0 when recovered, 2 absent, "
                    "3 otherwise.")
    run.add_argument("dumps", nargs="+", help="Dump files or directories (>= 2 dumps)")
    run.add_argument("--output-dir", required=True, help="Directory for every stage artifact")
    oracle = run.add_argument_group("oracle (exactly one)")
    oracle.add_argument("--oracle", dest="oracle_path", help="BYO oracle script")
    oracle.add_argument("--oracle-config", dest="oracle_config_path",
                        help="TOML config for --oracle")
    oracle.add_argument("--oracle-kind", dest="oracle_kind",
                        help="First-party format oracle (memdiver.oracles), e.g. gocryptfs-gcm")
    oracle.add_argument("--oracle-sample", dest="oracle_sample_path", metavar="PATH",
                        help="Evidence for --oracle-kind (e.g. a gocryptfs cipher dir)")
    oracle.add_argument("--oracle-param", action="append", type=_key_value,
                        dest="oracle_params", metavar="KEY=VALUE",
                        help="Parameter for --oracle-kind (repeatable; JSON values)")
    oracle.add_argument("--pcap", dest="pcap_path", help="pcap/pcapng of the same TLS session")
    oracle.add_argument("--tls-client-random", dest="tls_client_random")
    _add_stage_arguments(run)
    add_force_memory_argument(run)
    add_mixed_ok_argument(run)


def _add_stage_arguments(run: argparse.ArgumentParser) -> None:
    reduce = run.add_argument_group("search-reduce (default: the producer's)")
    for name, kind in _REDUCE_FLAGS:
        reduce.add_argument(f"--{name.replace('_', '-')}", type=kind, dest=name)
    bf = run.add_argument_group("brute force")
    bf.add_argument("--key-sizes", default="32", help="Comma-separated key sizes in bytes")
    bf.add_argument("--stride", type=int, default=1)
    bf.add_argument("--jobs", type=int, default=0, help="0 = auto")
    bf.add_argument("--first-hit", action="store_true", help="Stop at the first verified hit")
    bf.add_argument("--no-escalate", action="store_true",
                    help="No floor-free escalation after a miss (no verdict then)")
    bf.add_argument("--escalate-budget", type=int, dest="escalate_oracle_budget",
                    help="Cap on oracle calls during escalation")
    bf.add_argument("--n-values", help="Comma-separated N values: also run the N-sweep")
    ep = run.add_argument_group("emit")
    ep.add_argument("--no-emit", action="store_true", help="Skip the plugin")
    ep.add_argument("--template", choices=("anchor", "proven"), default="anchor",
                    dest="emit_template",
                    help="anchor: variance-anchor plugin; proven: a plugin that proves "
                         "the key with the format oracle (--oracle-kind only)")
    ep.add_argument("--name", dest="plugin_name", default="memdiver_plugin")
    ep.add_argument("--hit-index", type=int, default=0)
    ep.add_argument("--variance-threshold", type=float, default=None)
    run.add_argument("--region-filter", dest="region_filter",
                     help="Region view filter for .msl sources, e.g. heap,stack")


def _int_list(text: str) -> list:
    return [int(part) for part in text.split(",") if part.strip()]


def pipeline_run_kwargs(args: argparse.Namespace, dump_paths: list) -> Dict[str, Any]:
    """Producer kwargs; the producer's defaults stay where a flag was not given."""
    reduce = {name: getattr(args, name) for name, _ in _REDUCE_FLAGS
              if getattr(args, name) is not None}
    return {
        "dump_paths": dump_paths, "output_dir": args.output_dir,
        "oracle_path": args.oracle_path, "oracle_config_path": args.oracle_config_path,
        "oracle_kind": args.oracle_kind, "oracle_sample_path": args.oracle_sample_path,
        "oracle_params": dict(args.oracle_params) if args.oracle_params else None,
        "pcap_path": args.pcap_path, "tls_client_random": args.tls_client_random,
        "reduce_kwargs": reduce or None, "key_sizes": _int_list(args.key_sizes),
        "stride": args.stride, "jobs": args.jobs, "exhaustive": not args.first_hit,
        "escalate": not args.no_escalate,
        "escalate_oracle_budget": args.escalate_oracle_budget,
        "nsweep_n_values": _int_list(args.n_values) if args.n_values else None,
        "emit": not args.no_emit, "emit_template": args.emit_template,
        "plugin_name": args.plugin_name, "hit_index": args.hit_index,
        "variance_threshold": args.variance_threshold, "region_filter": args.region_filter,
        "force_memory": args.force_memory, "mixed_ok": args.mixed_ok,
    }


def _cmd_pipeline(args: argparse.Namespace) -> int:
    if getattr(args, "pipeline_action", None) != "run":
        print("usage: memdiver pipeline run DUMP DUMP ... --output-dir DIR --oracle ...",
              file=sys.stderr)
        return 1
    from memdiver.app.tools_pipeline_run import pipeline_run

    from .pipeline import _locate_key_dump_paths

    payload = pipeline_run(**pipeline_run_kwargs(args, _locate_key_dump_paths(args.dumps)))
    label = payload["verdict_label"] or "no verdict"
    print(f"memdiver pipeline run: {label} ({payload['verdict_reason']}); "
          f"hits={payload['verified_count']} plugin={payload['plugin_path']}",
          file=sys.stderr)
    emit(args, payload)
    return int(payload["exit_code"])
