"""CLI parsers: export-key-pattern / export-keylog / inspect-pcap.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_key_export_parsers`` adds them to the top-level subparsers in their
historical order.
Parser defaults are imported from their producers so the flags advertise the
SAME numbers/names the library applies.
"""

# Same reasoning again for --context / --max-offsets on the two key-location
# subcommands: the flags must advertise the SAME numbers the engine applies.
from memdiver.engine.key_location import DEFAULT_KEY_CONTEXT, DEFAULT_MAX_KEY_OFFSETS

from .._shared import VIEW_CHOICES, _decrypt_parent_parser


def add_key_export_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    # export-key-pattern (a signature anchored on an already-known secret)
    ekp = sub.add_parser(
        "export-key-pattern",
        help="Export a scanning signature anchored on a KNOWN secret "
             "(wildcards the key, keeps its neighbourhood)",
        parents=[_decrypt_parent_parser()],
    )
    ekp.add_argument("dumps", nargs="+",
                     help="Dump file paths or directories (N >= 2: a static "
                          "mask is a comparison). INCLUDE dumps in which the "
                          "key is absent — they are what wildcard the key.")
    ekp_form = ekp.add_mutually_exclusive_group(required=True)
    ekp_form.add_argument("--key-hex", help="The secret as hex bytes")
    ekp_form.add_argument("--keylog-line", help="One NSS key-log row")
    ekp.add_argument("--context", type=int, default=DEFAULT_KEY_CONTEXT,
                     help=f"Static-anchor bytes per side of the key (default "
                          f"{DEFAULT_KEY_CONTEXT})")
    # yara, NOT the producer's volatility3 — a documented per-surface default
    # divergence of the same kind as --order (rank here, offset in the producer).
    ekp.add_argument("--format", default="yara",
                     choices=("yara", "json", "volatility3", "vol3"),
                     help="Output format (default yara)")
    ekp.add_argument("--name", default="memdiver_key_pattern",
                     help="Pattern / rule name")
    ekp.add_argument("--min-static-ratio", type=float, default=0.3,
                     help="Minimum static-byte ratio for a pattern to be "
                          "emitted (default 0.3). A LOWER bound only — see the "
                          "key_fully_static diagnostic for the upper end.")
    ekp.add_argument("--view", choices=VIEW_CHOICES, default=None,
                     help="Byte view to read (default: the format's own)")
    ekp.add_argument("--output-dir",
                     help="Also write the rendered pattern into this directory")
    ekp.add_argument("--include-window-hex", action="store_true",
                     help="Include each dump's raw window bytes as hex")
    ekp.add_argument("--max-offsets", type=int, default=DEFAULT_MAX_KEY_OFFSETS,
                     help=f"Offsets returned per dump (default "
                          f"{DEFAULT_MAX_KEY_OFFSETS})")
    ekp.add_argument("-o", "--output", help="Output JSON file")
    ekp.add_argument("-v", "--verbose", action="store_true")
    # export-keylog
    ekl = sub.add_parser(
        "export-keylog",
        help="Emit a Wireshark-loadable NSS key log from recovered TLS secrets",
    )
    ekl.add_argument(
        "--secrets", required=True,
        help="JSON file: list of {secret_type, client_random, secret} dicts "
             "(client_random/secret are hex strings)",
    )
    ekl.add_argument("-o", "--output",
                     help="Output key-log file path (default: stdout)")
    ekl.add_argument("-v", "--verbose", action="store_true")
    # inspect-pcap
    ipc = sub.add_parser(
        "inspect-pcap",
        help="Summarise the TLS sessions in a capture (the pcap arm/validate step)",
    )
    ipc.add_argument("pcap", help="Path to a .pcap/.pcapng capture")
    ipc.add_argument("--pcap-max-records", type=int, default=None,
                     help="Cap the encrypted application-data records each "
                          "direction contributes (default: 16). Pass the same "
                          "value the brute-force run will use so the reported "
                          "caps are the caps actually in force")
    ipc.add_argument("--pcap-max-challenges", type=int, default=None,
                     help="Cap the total decryption challenges kept ACROSS all "
                          "sessions (default: uncapped). TLS 1.3 yields several "
                          "challenges per record, so this is not a record count")
    ipc.add_argument("--fields", action="store_true",
                     help="Also report each session's byte-addressable protocol "
                          "fields (randoms, session ids, SNI, key shares, "
                          "certificates) with their wire provenance, plus a "
                          "top-level field_index. These field ids are what "
                          "'locate-key --pcap-field' takes. Costs a second read "
                          "of the capture, so it is off by default")
    ipc.add_argument("--protocols", action="store_true",
                     help="Also report what protocols the capture holds "
                          "(TLS/QUIC/DTLS/SSH/HTTP), which resource_type would "
                          "read each, and whether anything installed can "
                          "decrypt it. Read this when session_count is 0: the "
                          "capture is not empty, it is something else. Never "
                          "errors -- an unrecognisable capture reports none")
    ipc.add_argument("-o", "--output",
                     help="Output JSON file (default: stdout)")
    ipc.add_argument("-v", "--verbose", action="store_true")
