"""``memdiver pipeline run``: the whole differential pipeline in one command.

Thin adapter over :func:`memdiver.app.tools_pipeline_run.pipeline_run` (the
producer behind the MCP ``pipeline_run`` tool and the web pipeline's stage
composition). N dumps (files or folders) + exactly one oracle (``--oracle``
script, ``--oracle-kind`` format oracle, or ``--pcap``) -> consensus ->
search-reduce -> brute-force -> escalate -> emit. Prints the payload as JSON
(stdout, or ``-o FILE``) and a verdict line on stderr. Exit code: 0 Recovered /
Floor too high, 2 Absent, 3 Inconclusive or no verdict.

``--method windows_heap`` reduces Windows process dumps by heap block,
``--method go_heap`` Go process dumps by heap slot and ``--method scudo``
Android Scudo process dumps by heap chunk instead of a positional consensus;
``--method auto`` (the default) picks one from the dumps
(:mod:`memdiver.app.pipeline_method`) and the stderr line says which.
``memdiver pipeline suggest-method DUMP...`` says what ``auto`` would pick
(:func:`memdiver.app.tools_pipeline_windows.suggest_pipeline_method`).
"""

import argparse
import sys
from typing import Any, Dict

from memdiver.app.vocabulary import (
    CANDIDATE_ORDERS,
    DEFAULT_ESCALATE,
    PIPELINE_METHOD_CHOICES,
    WINHEAP_ALLOCATOR_CHOICES,
)

from ._shared import (HEAP_POLICY_CHOICES, _decrypt_parent_parser, add_force_memory_argument,
                      add_mixed_ok_argument, emit, output_parent_parser)

_REDUCE_FLAGS = (("alignment", int), ("block_size", int), ("density_threshold", float),
                 ("min_variance", float), ("entropy_window", int),
                 ("entropy_threshold", float), ("min_region", int))


def add_pipeline_parser(sub) -> None:
    """Register the ``pipeline <action>`` group (``run``, ``suggest-method``)."""
    from .vol3 import _key_value

    group = sub.add_parser("pipeline", help="The differential pipeline in one command")
    actions = group.add_subparsers(dest="pipeline_action")
    run = actions.add_parser(
        "run", parents=[output_parent_parser(), _decrypt_parent_parser()],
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
                        action="append",
                        help="Evidence for --oracle-kind (e.g. a gocryptfs cipher dir). "
                             "Once: the first dump's. Repeated: one per dump, in dump order "
                             "('-' = none): a dump with its own sample has its key proven by "
                             "the format oracle for the plugin, one without by its memory")
    oracle.add_argument("--oracle-param", action="append", type=_key_value,
                        dest="oracle_params", metavar="KEY=VALUE",
                        help="Parameter for --oracle-kind (repeatable; JSON values)")
    oracle.add_argument("--pcap", dest="pcap_path", help="pcap/pcapng of the same TLS session")
    oracle.add_argument("--tls-client-random", dest="tls_client_random")
    _add_stage_arguments(run)
    add_force_memory_argument(run)
    add_mixed_ok_argument(run)
    suggest = actions.add_parser(
        "suggest-method", parents=[output_parent_parser(), _decrypt_parent_parser()],
        help="Show the pipeline method --method auto picks for N dumps",
        description="Probes the dumps read-only and names the method --method auto "
                    "picks: windows_heap when every dump is a native .msl of a "
                    "Windows process with a parsed segment / NT heap, go_heap for a "
                    "Go process cohort with readable runtime metadata, scudo for an "
                    "Android cohort whose dumps all name a Scudo primary mapping and "
                    "whose reference heap is detected as Scudo, else "
                    "positional, with the reason. An encrypted .msl cohort is probed "
                    "decrypted with --key-file / --passphrase / --kem-key-file (the "
                    "flags pipeline run takes), else suggests positional. "
                    "Informational: exit 0 either way.")
    suggest.add_argument("dumps", nargs="+", help="Dump files or directories")


def _add_stage_arguments(run: argparse.ArgumentParser) -> None:
    method = run.add_argument_group("method")
    method.add_argument("--method", choices=PIPELINE_METHOD_CHOICES, default=None,
                        help="auto (default): picked from the dumps (positional unless "
                             "they are a Windows heap, Go heap or Scudo cohort, and always "
                             "positional when a positional-only flag is given); "
                             "positional: a positional consensus, then search-reduce; "
                             "windows_heap: Windows heap blocks paired by signature; "
                             "go_heap: Go heap slots paired by span; "
                             "scudo: Android Scudo chunks paired by signature (heap methods: "
                             "first dump = reference; no N-sweep, region filter, reduce "
                             "flags, escalation or plugin)")
    method.add_argument("--heap-allocator", choices=WINHEAP_ALLOCATOR_CHOICES,
                        default="auto", dest="heap_allocator",
                        help="Windows heap parser hint for --method windows_heap")
    reduce = run.add_argument_group("search-reduce (default: the producer's)")
    for name, kind in _REDUCE_FLAGS:
        reduce.add_argument(f"--{name.replace('_', '-')}", type=kind, dest=name)
    reduce.add_argument("--order", choices=CANDIDATE_ORDERS, default=None,
                        help="Candidate order (default rank: the floor stays and the "
                             "strongest candidates come first; offset keeps the floor "
                             "in offset order; variance drops the floor)")
    reduce.add_argument("--heap-policy", choices=HEAP_POLICY_CHOICES, default=None,
                        dest="heap_policy",
                        help="off | annotate | mask | user_data. Default: user_data when "
                             "the variance floor resolves to 0 on a ptmalloc2 / golang / cpython "
                             "/ segment_heap / nt_heap reference heap, backed by a "
                             "fallback over the removed candidates when keys are "
                             "missing; else annotate. An explicit value always wins")
    bf = run.add_argument_group("brute force")
    bf.add_argument("--key-sizes", default="32", help="Comma-separated key sizes in bytes")
    bf.add_argument("--stride", type=int, default=1)
    bf.add_argument("--jobs", type=int, default=0, help="0 = auto")
    bf.add_argument("--first-hit", action="store_true", help="Stop at the first verified hit")
    # Default None = not given: the producer resolves it (DEFAULT_ESCALATE for
    # --method positional, off for the heap methods, where an explicit
    # --escalate is refused).
    bf.add_argument("--escalate", action=argparse.BooleanOptionalAction,
                    default=None,
                    help=f"Floor-free escalation after a miss or too few keys "
                         f"({'on' if DEFAULT_ESCALATE else 'off'} by default; "
                         "--no-escalate turns it off, no verdict after a miss then; "
                         "refused with a heap --method)")
    bf.add_argument("--expected-keys", type=int, default=None, metavar="N",
                    help="At least N distinct keys are expected; escalate also when "
                         "brute force verified fewer, and keep every additional key "
                         "the escalation verifies (default: escalate only on no hit)")
    bf.add_argument("--escalate-budget", type=int, dest="escalate_oracle_budget",
                    help="Cap on oracle calls during escalation")
    bf.add_argument("--n-values", help="Comma-separated N values: also run the N-sweep")
    ep = run.add_argument_group("emit")
    # Default None = not given: on for --method positional, off for the heap
    # methods. An explicit --emit is refused there, except with --method scudo,
    # which writes its own block-header plugin.
    ep.add_argument("--emit", action=argparse.BooleanOptionalAction, default=None,
                    help="Generate the Volatility 3 plugin (default for --method "
                         "positional; --no-emit skips it; --method scudo emits its "
                         "own block-header plugin; refused with the other heap "
                         "methods)")
    ep.add_argument("--template", choices=("auto", "anchor", "proven"), default="auto",
                    dest="emit_template",
                    help="auto (default): the proven plugin when the run allows it, else "
                         "the anchor plugin with the reason; anchor: variance-anchor plugin "
                         "(no oracle); proven: a plugin that proves the key with the format "
                         "oracle (--oracle-kind only), else a named refusal")
    ep.add_argument("--name", dest="plugin_name", default="memdiver_plugin")
    ep.add_argument("--hit-index", type=int, default=0)
    ep.add_argument("--variance-threshold", type=float, default=None)
    ep.add_argument("--emit-test-pcap", action="append", dest="emit_test_pcaps",
                    metavar="PCAP",
                    help="--method scudo with --pcap: the capture of each dump for the "
                         "plugin's test pass, once per dump in order ('-' = untested); "
                         "default: the capture with the dump's stem")
    run.add_argument("--region-filter", dest="region_filter",
                     help="Region view filter for .msl sources, e.g. heap,stack")


def _oracle_samples(given: Any) -> Dict[str, Any]:
    """``--oracle-sample`` once -> the reference's sample; repeated -> one per dump."""
    if isinstance(given, str) or not given:
        return {"oracle_sample_path": given or None}
    if len(given) == 1:
        return {"oracle_sample_path": given[0]}
    return {"oracle_sample_path": None,
            "oracle_samples": [None if s in ("-", "") else s for s in given]}


def _int_list(text: str) -> list:
    return [int(part) for part in text.split(",") if part.strip()]


def pipeline_run_kwargs(args: argparse.Namespace, dump_paths: list) -> Dict[str, Any]:
    """Translate explicit flags into keyword arguments for the pipeline."""
    reduce = {name: getattr(args, name) for name, _ in _REDUCE_FLAGS
              if getattr(args, name) is not None}
    if getattr(args, "order", None) is not None:
        reduce["order"] = args.order
    if getattr(args, "heap_policy", None) is not None:
        reduce["heap_policy"] = args.heap_policy
    return {
        "dump_paths": dump_paths, "output_dir": args.output_dir,
        "oracle_path": args.oracle_path, "oracle_config_path": args.oracle_config_path,
        "oracle_kind": args.oracle_kind, **_oracle_samples(args.oracle_sample_path),
        "oracle_params": dict(args.oracle_params) if args.oracle_params else None,
        "pcap_path": args.pcap_path, "tls_client_random": args.tls_client_random,
        "reduce_kwargs": reduce or None, "key_sizes": _int_list(args.key_sizes),
        "stride": args.stride, "jobs": args.jobs, "exhaustive": not args.first_hit,
        "escalate": args.escalate,
        "escalate_oracle_budget": args.escalate_oracle_budget,
        "expected_keys": getattr(args, "expected_keys", None),
        "nsweep_n_values": _int_list(args.n_values) if args.n_values else None,
        "emit": args.emit, "emit_template": args.emit_template,
        "plugin_name": args.plugin_name, "hit_index": args.hit_index,
        "variance_threshold": args.variance_threshold, "region_filter": args.region_filter,
        "emit_test_pcaps": ([None if p in ("-", "") else p for p in args.emit_test_pcaps]
                            if getattr(args, "emit_test_pcaps", None) else None),
        "force_memory": args.force_memory, "mixed_ok": args.mixed_ok,
        "method": getattr(args, "method", None),
        "heap_allocator": getattr(args, "heap_allocator", "auto"),
        "key_file": getattr(args, "key_file", None),
        "passphrase": getattr(args, "passphrase", None),
        "kem_key_file": getattr(args, "kem_key_file", None),
    }


def _cmd_pipeline(args: argparse.Namespace) -> int:
    action = getattr(args, "pipeline_action", None)
    if action == "suggest-method":
        return _cmd_pipeline_suggest_method(args)
    if action != "run":
        print("usage: memdiver pipeline run DUMP DUMP ... --output-dir DIR --oracle ...\n"
              "       memdiver pipeline suggest-method DUMP DUMP ...",
              file=sys.stderr)
        return 1
    from memdiver.app.tools_pipeline_run import pipeline_run

    from .pipeline import _locate_key_dump_paths

    payload = pipeline_run(**pipeline_run_kwargs(args, _locate_key_dump_paths(args.dumps)))
    label = payload["verdict_label"] or "no verdict"
    print(f"memdiver pipeline run: {label} ({payload['verdict_reason']}); "
          f"hits={payload['verified_count']} {plugin_text(payload)} "
          f"method={payload.get('method_effective')} ({payload.get('method_source')})",
          file=sys.stderr)
    for warning in payload.get("warnings") or []:
        print(f"memdiver pipeline run: warning: {warning['message']}", file=sys.stderr)
    emit(args, payload)
    return int(payload["exit_code"])


def plugin_text(payload: Dict[str, Any]) -> str:
    """``plugin=<path> template=<t>``, or ``plugin=none [code] message`` on a refusal."""
    emit = payload.get("emit") or {}
    if payload.get("plugin_path"):
        return f"plugin={payload['plugin_path']} template={emit.get('template') or 'anchor'}"
    reason = emit.get("refusal")
    if reason:
        return f"plugin=none [{reason['code']}] {reason['message']}"
    return "plugin=none"


def _cmd_pipeline_suggest_method(args: argparse.Namespace) -> int:
    """Show the method ``--method auto`` picks for the dumps (informational).

    Routes through :func:`memdiver.app.tools_pipeline_windows.suggest_pipeline_method`
    (the MCP ``suggest_pipeline_method`` tool and the web method suggestion use
    it too); prints the JSON (stdout or ``-o``) and the suggestion on stderr. The
    decryption flags are ``pipeline run``'s; a missing key file is refused.
    """
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    from .pipeline import _locate_key_dump_paths

    payload = suggest_pipeline_method(
        _locate_key_dump_paths(args.dumps), key_file=getattr(args, "key_file", None),
        passphrase=getattr(args, "passphrase", None),
        kem_key_file=getattr(args, "kem_key_file", None))
    print(f"memdiver pipeline suggest-method: {payload['method']} ({payload['reason']})",
          file=sys.stderr)
    emit(args, payload)
    return 0
