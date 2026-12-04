"""Register candidate analysis, reduction, verification, and export stages."""

import argparse

from memdiver.app.tools_pipeline import DEFAULT_MAX_RETURNED_REGIONS, DEFAULT_RESOURCE_TYPE
from memdiver.app.vocabulary import CANDIDATE_ORDERS, DEFAULT_CANDIDATE_ORDER, DEFAULT_ESCALATE
# Same reasoning for --neighborhood-pad: the flag must advertise the SAME pad
# the engine applies, so it imports the canonical constant instead of repeating
# the literal (this file used to be one of four places holding a bare 64).
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from .._consensus_options import add_consensus_regime_arguments
from .._shared import (
    SEARCH_REDUCE_ALLOCATOR_CHOICES,
    _decrypt_parent_parser,
    add_allocator_argument,
    add_force_memory_argument,
    add_heap_policy_argument,
    add_mixed_ok_argument,
)
from ..pipeline import DEFAULT_AUTO_EXPORT_CONTEXT

#: Shared help text for ``--neighborhood-pad`` (brute-force + auto-floor).
_NEIGHBORHOOD_PAD_HELP = (
    "Bytes of context sliced on EACH side of a hit for the emitted "
    "neighborhood window (window = pad + key_size + pad, so 160 bytes for a "
    "32-byte key at the default). This value is baked into every Volatility3 "
    "plugin and YARA rule MemDiver emits, so changing it rewrites the emitted "
    f"signature (default: {DEFAULT_NEIGHBORHOOD_PAD})"
)


def add_pipeline_stage_parsers(sub) -> None:
    """Add these commands to *sub* in CLI help order."""
    # search-reduce
    sr = sub.add_parser(
        "search-reduce",
        help="Reduce candidate set: variance → alignment → entropy "
             "(generic/Welford), or an Android Scudo / Windows heap / Go heap "
             "session (auto: the method picked from the collected dumps)",
        parents=[_decrypt_parent_parser()],
    )
    sr.add_argument("--state", required=True,
                    help="Path to a consensus state JSON: a generic (Welford) "
                         "session, a heap-auto collect session "
                         "(consensus-begin --allocator auto: the heap method - "
                         "Windows heap, Go heap, or Scudo - is picked from the "
                         "collected dumps here), an Android Scudo collect "
                         "session (consensus-begin --allocator scudo), a Windows "
                         "heap collect session (consensus-begin --allocator "
                         "windows_heap) or a Go heap collect session "
                         "(consensus-begin --allocator go_heap). The state's "
                         "kind selects the pipeline.")
    sr.add_argument("--reference-dump", required=True,
                    help="One dump file used for per-region entropy sampling "
                         "(generic), or the dump brute-force will read and whose "
                         "flat 'vas' offsets the regions are in (Scudo / Windows "
                         "heap / Go heap; must be one of the collected dumps)")
    sr.add_argument("--alignment", type=int, default=8)
    sr.add_argument("--block-size", type=int, default=32)
    sr.add_argument("--density-threshold", type=float, default=0.5)
    sr.add_argument("--min-variance", type=float, default=None,
                    help="Variance floor for candidate regions. Left unset it "
                         "scales with the dump count N (0 for N<=5, 500 at 10, "
                         "1500 at 20, 2000 at 30 and 40, 2500 for N>=50, linear in "
                         "between), or is 0 when --classes is given. The output's "
                         "'recommended_floor' is a data-driven suggestion to "
                         "consider here (0.0 = too few dumps / no crypto "
                         "component: keep everything).")
    sr.add_argument("--entropy-window", type=int, default=32)
    sr.add_argument("--entropy-threshold", type=float, default=4.5)
    sr.add_argument("--min-region", type=int, default=16)
    sr.add_argument("--max-region", type=int, default=0,
                    help="Drop regions LONGER than this many bytes (0 = unbounded)")
    sr.add_argument("--classes",
                    help="Comma-separated ByteClass bands to keep: invariant, "
                         "structural, pointer, key_candidate. Applied IN "
                         "ADDITION to an explicit --min-variance; left unset, "
                         "the floor is 0 so the class query is the cut.")
    sr.add_argument("--order", choices=CANDIDATE_ORDERS, default=DEFAULT_CANDIDATE_ORDER,
                    help="Order of the emitted regions (default rank: the "
                         "variance floor stays and the strongest regions come "
                         "first; 'offset' keeps the floor in offset order). "
                         "'variance' lists them by descending mean variance and "
                         "sets the variance floor to 0 (--min-variance is "
                         "ignored). Every region carries 'rank' and 'score' "
                         "either way.")
    sr.add_argument("--key-sizes", default="32",
                    help="Scudo / Windows heap / Go heap session only: "
                         "comma-separated key sizes (default 32, brute-force's "
                         "default; 48 for TLS_AES_256_GCM_SHA384). They size the "
                         "reported window estimate and never filter, except in a "
                         "Scudo session with window refinement (the default): "
                         "there they are the sizes the regions are cut for, so "
                         "brute-force must use the same --key-sizes. Ignored by "
                         "the generic/Welford path.")
    sr.add_argument("--no-window-refine", action="store_true",
                    help="Scudo session only: write every kept chunk whole instead "
                         "of cutting it down to the windows that can hold a "
                         "per-run key (8-byte words no other dump holds, plus the "
                         "entropy gate; every offset, no 8-byte grid). Refinement "
                         "cuts a real app heap ~200x; word novelty adds a ~1e-11 "
                         "chance per key of dropping it. Ignored by the "
                         "generic/Welford path.")
    sr.add_argument("--no-entropy-filter", action="store_true",
                    help="Scudo session only: refine by word novelty alone, "
                         "without the entropy gate. Removes the gate's chance of "
                         "dropping a uniformly random key (1.4e-4 at 32 bytes, "
                         "8.7e-6 at 48), at ~15x the windows. Ignored by the "
                         "generic/Welford path and with --no-window-refine.")
    sr.add_argument("-o", "--output", required=True, help="Output candidates.json")
    sr.add_argument("-v", "--verbose", action="store_true")
    # Heap roles come from the --state session's per-dump projections
    # (consensus-begin --size N --allocator auto|<reduce-ready>), else from the
    # reference dump alone; --allocator off keeps the historical payload.
    reduce_ready = ", ".join(c for c in SEARCH_REDUCE_ALLOCATOR_CHOICES
                             if c not in ("auto", "off"))
    add_allocator_argument(
        sr, choices=SEARCH_REDUCE_ALLOCATOR_CHOICES,
        help_text="Heap allocator for heap-aware reduction (default: auto). "
                  "Uses the session's merged heap projections when "
                  "consensus-begin recorded them, else analyses the "
                  f"--reference-dump alone; {reduce_ready} only. 'off' disables "
                  "heap analysis (and is refused with --heap-policy mask). "
                  "Ignored for an Android Scudo, Windows heap or Go heap "
                  "session, whose state fixes the allocator.")
    add_heap_policy_argument(sr)
    # Scudo / Windows heap / Go heap session only: lift the cohort.mixed refusal
    # when the collected dumps span experiment cohorts on purpose. Ignored by the
    # generic/Welford path.
    add_mixed_ok_argument(sr)
    # analyze-candidates (the exploratory path: no oracle, no capture)
    ac = sub.add_parser(
        "analyze-candidates",
        help="Rank candidate regions across N dumps (no oracle needed)",
        parents=[_decrypt_parent_parser()],
    )
    ac.add_argument("dumps", nargs="+", help="Dump file paths or directories (N >= 2)")
    ac.add_argument("--classes",
                    help="Comma-separated ByteClass bands to keep: invariant, "
                         "structural, pointer, key_candidate. Real key material "
                         "is class-MIXED, so prefer all three non-invariant "
                         "bands over key_candidate alone.")
    ac.add_argument("--min-variance", type=float, default=None,
                    help="Variance floor. Left unset it resolves against "
                         "--classes: scaled with the dump count N with no class "
                         "named (0 for N<=5 up to 2500 for N>=50), 0 with one, so "
                         "a class query is not silently re-narrowed by this floor.")
    ac.add_argument("--min-region", type=int, default=16)
    ac.add_argument("--max-region", type=int, default=0,
                    help="Drop regions LONGER than this many bytes (0 = unbounded)")
    ac.add_argument("--alignment", type=int, default=8)
    ac.add_argument("--block-size", type=int, default=32)
    ac.add_argument("--density-threshold", type=float, default=0.5)
    ac.add_argument("--entropy-window", type=int, default=32)
    ac.add_argument("--entropy-threshold", type=float, default=4.5)
    ac.add_argument("--order", choices=("offset", "rank"), default=DEFAULT_CANDIDATE_ORDER,
                    help="Order of the emitted regions (default rank, best "
                         "first). Every region carries 'rank' and 'score' "
                         "either way.")
    ac.add_argument("--max-returned", type=int,
                    default=DEFAULT_MAX_RETURNED_REGIONS,
                    help=f"Cap the returned regions to this many best-ranked "
                         f"rows (default {DEFAULT_MAX_RETURNED_REGIONS}, "
                         f"0 = uncapped)")
    ac.add_argument("--normalize", action="store_true",
                    help="ASLR-aware normalization for native .msl inputs")
    ac.add_argument("--project-id", default="",
                    help="Project to file the stored comparison under")
    ac.add_argument("-o", "--output", help="Output JSON file")
    ac.add_argument("-v", "--verbose", action="store_true")
    add_force_memory_argument(ac)
    add_heap_policy_argument(ac)
    add_allocator_argument(ac)
    add_consensus_regime_arguments(ac)
    # brute-force
    bf = sub.add_parser(
        "brute-force",
        help="Iterate candidates through a user oracle script",
        parents=[_decrypt_parent_parser()],
    )
    bf.add_argument("--candidates", required=True, help="candidates.json from search-reduce")
    bf.add_argument("--dump", required=True, help="Reference dump file")
    bf.add_argument("--oracle", help="Path to user Python oracle script "
                    "(mutually exclusive with --pcap)")
    bf.add_argument("--oracle-config", help="Optional TOML config passed to build_oracle")
    bf.add_argument("--pcap", help="pcap/pcapng of the same TLS session; confirm a "
                    "recovered key decrypts real captured records via the "
                    "first-party trusted oracle (mutually exclusive with --oracle)")
    bf.add_argument("--tls-client-random", help="Hex TLS client_random restricting "
                    "the pcap oracle to one session")
    bf.add_argument("--pcap-max-records", type=int, default=None,
                    help="Cap the encrypted application-data records each direction "
                    "of a captured session contributes to the pcap oracle "
                    "(default: 16). Lower it for speed, raise it for coverage; "
                    "'inspect-pcap' reports whether a capture is being clipped")
    bf.add_argument("--pcap-max-challenges", type=int, default=None,
                    help="Cap the total challenges the pcap oracle keeps across "
                    "all sessions (default: uncapped). A cap silently discards "
                    "verification work, so it is set explicitly, never by default")
    bf.add_argument("--resource-type", default=DEFAULT_RESOURCE_TYPE,
                    help="Registered verification resource the capture is read "
                    "through (default: tls-pcap, the first-party one for TLS "
                    "over TCP and TLS 1.3 over QUIC). Only change it when the "
                    "capture holds a protocol "
                    "another installed resource handles: "
                    "'inspect-pcap --protocols' lists what a capture holds and "
                    "which resource_type can decrypt each")
    bf.add_argument("--persist-ground-truth", action="store_true",
                    help="Record confirmed hits in the project ground-truth ledger "
                    "(opt-in; no-op if the DuckDB backend is unavailable)")
    bf.add_argument("--key-sizes", default="32", help="Comma-separated key sizes in bytes")
    bf.add_argument("--stride", type=int, default=1,
                    help="Candidate offset step in bytes. Only offsets that are multiples of the stride are tested, so a secret that is not stride-aligned is never reached; the default 1 walks every offset (full coverage). Raise it to trade coverage for speed (default: 1)")
    bf.add_argument("--jobs", type=int, default=0,
                    help="Brute-force worker processes. 0 (default) auto-selects: serial for a small or --first-hit sweep, otherwise a small pool. Any explicit value is used verbatim; 1 forces serial (default: 0)")
    bf.add_argument("--first-hit", action="store_true",
                    help="Stop at the first verified candidate (default: exhaustive)")
    bf.add_argument("--state", help="Consensus state path (attaches neighborhood variance)")
    bf.add_argument("--neighborhood-pad", type=int, default=DEFAULT_NEIGHBORHOOD_PAD,
                    help=_NEIGHBORHOOD_PAD_HELP)
    bf.add_argument("--top-k", type=int, default=10)
    bf.add_argument("-o", "--output", required=True, help="Output hits.json")
    bf.add_argument("-v", "--verbose", action="store_true")
    # n-sweep
    ns = sub.add_parser(
        "n-sweep",
        help="Sweep N=1..N_max; emit survivor-count curve + oracle hits",
        parents=[_decrypt_parent_parser()],
    )
    ns.add_argument("--runs-dir", required=True, help="Directory containing run_* subdirs")
    ns.add_argument("--dump-glob", default="*.msl", help="Glob under each run")
    ns.add_argument("--n-values", default="1,3,5,10,20,30,50,75,100")
    ns.add_argument("--alignment", type=int, default=8)
    ns.add_argument("--block-size", type=int, default=32)
    ns.add_argument("--density-threshold", type=float, default=0.5)
    ns.add_argument("--min-variance", type=float, default=None,
                    help="Variance floor. Left unset it scales with each swept "
                         "N (0 for N<=5 up to 2500 for N>=50).")
    ns.add_argument("--entropy-window", type=int, default=32)
    ns.add_argument("--entropy-threshold", type=float, default=4.5)
    ns.add_argument("--min-region", type=int, default=16)
    ns.add_argument("--oracle", help="Path to user oracle script "
                    "(mutually exclusive with --pcap)")
    ns.add_argument("--oracle-config", help="Optional TOML config")
    ns.add_argument("--pcap", help="pcap/pcapng of the same TLS session; the sweep "
                    "re-verifies against real captured records through the "
                    "first-party trusted oracle at every N (mutually exclusive "
                    "with --oracle)")
    ns.add_argument("--tls-client-random", help="Hex TLS client_random restricting "
                    "the pcap oracle to one session")
    ns.add_argument("--pcap-max-records", type=int, default=None,
                    help="Cap the encrypted application-data records each direction "
                    "of a captured session contributes to the pcap oracle "
                    "(default: 16); same knob 'brute-force' takes")
    ns.add_argument("--pcap-max-challenges", type=int, default=None,
                    help="Cap the total challenges the pcap oracle keeps across "
                    "all sessions (default: uncapped)")
    ns.add_argument("--resource-type", default=DEFAULT_RESOURCE_TYPE,
                    help="Registered verification resource the capture is read "
                    "through (default: tls-pcap, the first-party one for TLS "
                    "over TCP and TLS 1.3 over QUIC). Only change it when the "
                    "capture holds a protocol "
                    "another installed resource handles: "
                    "'inspect-pcap --protocols' lists what a capture holds and "
                    "which resource_type can decrypt each")
    ns.add_argument("--key-sizes", default="32")
    ns.add_argument("--stride", type=int, default=1,
                    help="Candidate offset step in bytes. Only offsets that are multiples of the stride are tested, so a secret that is not stride-aligned is never reached; the default 1 walks every offset (full coverage). Raise it to trade coverage for speed (default: 1)")
    ns.add_argument("--first-hit", action="store_true")
    ns.add_argument("--escalate", action=argparse.BooleanOptionalAction,
                    default=DEFAULT_ESCALATE,
                    help="If no checkpoint finds a hit, run a floor-free "
                         "descending-variance sweep once at the terminal N "
                         "(reuses the in-memory variance; no re-fold). On by "
                         "default; --no-escalate turns it off")
    ns.add_argument("--escalate-oracle-budget", type=int, default=None,
                    help="Optional cap on oracle calls during escalation "
                         "(default: exhaustive)")
    ns.add_argument("--output-dir", required=True, help="Directory for report.{json,md,html}")
    add_mixed_ok_argument(ns)
    ns.add_argument("-v", "--verbose", action="store_true")
    # auto-floor
    af = sub.add_parser(
        "auto-floor",
        help="Automated ground-truth-free variance-floor selection (single verdict)",
        parents=[_decrypt_parent_parser()],
    )
    af.add_argument("--state", required=True, help="Path to consensus state JSON")
    af.add_argument("--reference-dump", required=True,
                    help="One dump the oracle verifies candidates against")
    af.add_argument("--oracle", required=True, help="Path to user Python oracle script")
    af.add_argument("--oracle-config", help="Optional TOML config passed to build_oracle")
    af.add_argument("--key-sizes", default="32", help="Comma-separated key sizes in bytes")
    af.add_argument("--stride", type=int, default=1,
                    help="Candidate offset step in bytes. The default 1 walks every offset (full coverage); raise it to trade coverage for speed (default: 1)")
    af.add_argument("--alignment", type=int, default=8)
    af.add_argument("--block-size", type=int, default=32)
    af.add_argument("--density-threshold", type=float, default=0.5)
    af.add_argument("--entropy-window", type=int, default=32)
    af.add_argument("--entropy-threshold", type=float, default=4.5)
    af.add_argument("--min-region", type=int, default=16)
    af.add_argument("--phi0-method", default="pmin", choices=["pmin", "otsu"],
                    help="Recommended-floor method: 'pmin' (phi=p_min*sigma_k^2, "
                         "default) or 'otsu' (legacy data-driven valley fit)")
    af.add_argument("--p-min", type=float, default=0.35,
                    help="Retention policy for --phi0-method pmin: retain keys "
                         "whose per-run correspondence >= p_min (default 0.35)")
    af.add_argument("--coverage", type=float, default=None,
                    help="Precomputed cross-run coverage-intersection C∩ in [0,1] "
                         "(gates/qualifies the ABSENT verdict)")
    af.add_argument("--correspondence", type=float, default=None,
                    help="Precomputed correspondence score in [0,1] (reported)")
    af.add_argument("--filter-recall", type=float, default=None,
                    help="Precomputed entropy/alignment filter recall in [0,1]")
    af.add_argument("--min-coverage", type=float, default=0.80)
    af.add_argument("--self-test-trials", type=int, default=8,
                    help="Oracle self-test random-negative probes (lower for "
                         "one-shot/rate-limited oracles; each costs one call)")
    af.add_argument("--oracle-budget", type=int, default=None,
                    help="Max total oracle calls; if the maximal set is not "
                         "exhausted within budget, the verdict is INCONCLUSIVE(cost), "
                         "never a false ABSENT")
    af.add_argument("--alignment-quality", type=float, default=None,
                    help="Precomputed per-region alignment quality in [0,1]; below "
                         "--min-alignment a no-hit is INCONCLUSIVE(alignment)")
    af.add_argument("--min-alignment", type=float, default=0.5)
    af.add_argument("--managed-region", action="store_true",
                    help="Target is a managed runtime / moving-GC heap: a no-hit is "
                         "INCONCLUSIVE(regime) (off-grid object headers may hide the key)")
    af.add_argument("--neighborhood-pad", type=int, default=DEFAULT_NEIGHBORHOOD_PAD,
                    help=_NEIGHBORHOOD_PAD_HELP)
    af.add_argument("--positive-control",
                    help="Hex of a known-good key for the oracle self-test (optional)")
    af.add_argument("--output-dir", required=True, help="Directory for verdict.json/report.md")
    af.add_argument("-v", "--verbose", action="store_true")
    # emit-plugin
    ep_emit = sub.add_parser(
        "emit-plugin",
        help="Emit a Volatility3 plugin from a brute-force hit neighborhood",
        parents=[_decrypt_parent_parser()],
    )
    ep_emit.add_argument("--hit", required=True, help="hits.json from brute-force")
    ep_emit.add_argument("--reference", required=True, help="Reference dump file")
    ep_emit.add_argument("--name", required=True, help="Plugin class / rule name")
    ep_emit.add_argument("--hit-index", type=int, default=0)
    ep_emit.add_argument("--description")
    ep_emit.add_argument(
        "--variance-threshold", type=float, default=None,
        help="Max variance for static bytes (default: 2000). Lower values "
        "produce more wildcards → more cross-session robust patterns.",
    )
    ep_emit.add_argument("-o", "--output", required=True, help="Output .py file path")
    ep_emit.add_argument("-v", "--verbose", action="store_true")
    # emit-plugin-scudo
    es = sub.add_parser(
        "emit-plugin-scudo",
        help="Emit and test the Volatility3 plugin of a finished Scudo run "
             "(block header + key offset, keys proven from memory alone)",
        parents=[_decrypt_parent_parser()],
    )
    es.add_argument("dumps", nargs="+",
                    help="The run's dumps, the reference (the dump of --hits) first")
    es.add_argument("--hits", required=True, help="The run's hits.json (reference hits)")
    es.add_argument("--candidates", required=True,
                    help="The run's candidates.json (search-reduce --method scudo)")
    es.add_argument("--name", default="memdiver_plugin", help="Plugin module name")
    es.add_argument("--description")
    es_oracle = es.add_mutually_exclusive_group()
    es_oracle.add_argument("--oracle", dest="oracle_path",
                           help="BYO oracle that tests the plugin on every dump")
    es_oracle.add_argument("--pcap", dest="pcap_path",
                           help="The reference's capture (pcap test pass)")
    es.add_argument("--oracle-config", dest="oracle_config_path",
                    help="TOML config of --oracle")
    es.add_argument("--test-pcap", action="append", dest="test_pcaps", metavar="PCAP",
                    help="The capture of each dump for the test pass, once per dump in "
                         "order ('-' = untested); default: the capture with the dump's stem")
    es.add_argument("--resource-type", default="tls-pcap",
                    help="Verification resource of the pcap test pass (default: tls-pcap)")
    es.add_argument("--no-test", dest="test", action="store_false",
                    help="Write the plugin without the test pass")
    es.add_argument("--no-mask", dest="mask", action="store_false",
                    help="Write no ranking mask (the mask never drops a block)")
    es.add_argument("-o", "--output-dir", required=True,
                    help="Directory for <name>.py, <name>.recipe.json, <name>_test.json")
    es.add_argument("-v", "--verbose", action="store_true")
    # export
    ex = sub.add_parser("export", help="Export pattern as YARA/JSON/Volatility3",
                        parents=[_decrypt_parent_parser()])
    ex.add_argument("dumps", nargs="+", help="Dump file paths or directories")
    ex.add_argument("--offset", type=lambda x: int(x, 0), default=None,
                    help="Region offset (hex or decimal)")
    ex.add_argument("--length", type=int, default=None, help="Region length in bytes")
    ex.add_argument("--auto", action="store_true",
                    help="Auto-detect largest KEY_CANDIDATE region")
    # default=None, NOT 32: the manual (--offset/--length) path cannot honour
    # --context at all, so it must be able to tell "omitted" from an explicit
    # value and refuse only the latter. The 32 is resolved in _cmd_export.
    ex.add_argument("--context", type=int, default=None,
                    help=f"--auto only: static-anchor bytes kept on each side "
                         f"of the AUTO-DETECTED region (default: "
                         f"{DEFAULT_AUTO_EXPORT_CONTEXT}). Not applicable with "
                         f"--offset/--length -- use `export-key-pattern "
                         f"--context N` to pad a known key instead")
    ex.add_argument("--name", default="memdiver_pattern", help="Pattern name")
    ex.add_argument("--format", default="volatility3",
                    choices=["yara", "json", "volatility3", "vol3"])
    ex.add_argument("--min-static-ratio", type=float, default=0.3,
                    help="Minimum static byte ratio (default: 0.3)")
    ex.add_argument("--align", action="store_true",
                    help="Use alignment-filtered candidates for auto-detection")
    ex.add_argument("-o", "--output", help="Output file path")
    ex.add_argument("-v", "--verbose", action="store_true")
    add_force_memory_argument(ex)
