"""CLI parsers: locate-key / locate-field-pairs.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_locate_parsers`` adds them to the top-level subparsers in their
historical order.
Parser defaults are imported from their producers so the flags advertise the
SAME numbers/names the library applies.
"""

import argparse

# ``DEFAULT_PAIR_FIELD_ID`` is locate-field-pairs' --field-id: the producer
# picks ``client_random`` because it is the one field every TLS version carries
# and is unique per handshake, so the flag advertises that choice rather than
# re-spelling it.
from memdiver.app.tools_pipeline import DEFAULT_PAIR_FIELD_ID
# Same reasoning again for --context / --max-offsets on the two key-location
# subcommands: the flags must advertise the SAME numbers the engine applies.
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

from .._shared import VIEW_CHOICES, _decrypt_parent_parser, add_allocator_argument


def add_locate_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    # locate-key (where ONE known secret sits across N dumps)
    # The epilog is the scripting contract (cli.pipeline._LOCATE_KEY_EXIT plus
    # the CapabilityError backstop below); Raw* keeps its table aligned.
    lk = sub.add_parser(
        "locate-key",
        help="Locate a KNOWN secret across N dumps (exit 0 found / 3 absent / "
             "2 not searched or invalid input)",
        description="Search every given dump for ONE known secret and report "
                    "where it sits. The verdict is three-valued, so a dump "
                    "that could not be read is never reported as an absence.",
        epilog="exit codes:\n"
               "  0  found — the secret is in at least one searched dump\n"
               "  3  absent — every dump was searched, the secret is in none\n"
               # One line per row: sphinx-argparse renders this epilog as
               # reStructuredText, where a deeper-indented continuation line
               # is an "Unexpected indentation" error.
               "  2  not searched — no dump could be searched (unreadable / "
               "too small)\n"
               "  2  invalid input — bad hex, missing dump path, bad "
               "--pcap-field, locked encrypted dump\n"
               "\n"
               "The JSON payload (-o) is written for 0, 3 and 2-not-searched;\n"
               "invalid input writes none.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[_decrypt_parent_parser()],
    )
    lk.add_argument("dumps", nargs="+",
                    help="Dump file paths or directories (N >= 1: locating a "
                         "key in ONE dump is a complete answer)")
    lk_form = lk.add_mutually_exclusive_group(required=True)
    lk_form.add_argument("--key-hex",
                         help="The secret as hex bytes ('aa bb cc' and "
                              "'0xaabbcc' both accepted)")
    lk_form.add_argument("--keylog-line",
                         help="One NSS key-log row: "
                              "'<LABEL> <client_random_hex> <secret_hex>'")
    # The SYMBOLIC form (C2): name a handshake field instead of pasting its
    # bytes. In the same mutually-exclusive group as the two hex forms, so the
    # parser refuses a mixture before the producer is ever reached.
    lk_form.add_argument("--pcap-field", metavar="FIELD_ID",
                         help="Read the needle off the wire instead of pasting "
                              "it: a field id from --pcap, e.g. 'client_random' "
                              "or 'sni'. List them with "
                              "'inspect-pcap --fields'. Only searchable fields "
                              "are accepted (a short field matches everywhere)")
    lk.add_argument("--pcap",
                    help="Capture --pcap-field is read from (required with it). "
                         "Same spelling as brute-force's --pcap")
    lk.add_argument("--pcap-session", metavar="CLIENT_RANDOM",
                    help="Which session's --pcap-field to take, by client_random "
                         "hex. Needed only when the capture holds several: "
                         "there is no default, because the wrong session's field "
                         "is a valid-looking needle from another handshake")
    lk.add_argument("--view", choices=VIEW_CHOICES, default=None,
                    help="Byte view to search (default: the format's own — "
                         "'raw' for raw dumps, 'vas' for .msl)")
    lk.add_argument("--max-offsets", type=int, default=DEFAULT_MAX_KEY_OFFSETS,
                    help=f"Offsets RETURNED per dump (default "
                         f"{DEFAULT_MAX_KEY_OFFSETS}); hit_count stays the "
                         f"true total either way")
    lk.add_argument("-o", "--output", help="Output JSON file")
    lk.add_argument("-v", "--verbose", action="store_true")
    add_allocator_argument(lk)
    # locate-field-pairs (N (dump, capture) pairs, each with its OWN needle)
    lfp = sub.add_parser(
        "locate-field-pairs",
        help="Locate a handshake FIELD across N dumps, each dump taking the "
             "field from its own capture (exit 0 found / 3 absent / 2 nothing "
             "searched)",
        parents=[_decrypt_parent_parser()],
    )
    lfp.add_argument("dumps", nargs="*",
                     help="Dump file paths or directories. Each finds the "
                          "capture of the run it lives in (run_data/traffic."
                          "pcap*, meta.json's 'capture', or a capture beside "
                          "the dumps). Mutually exclusive with --pairs")
    lfp.add_argument("--pairs", metavar="JSON",
                     help="Explicit pairings instead of discovery: a JSON file "
                          "(or inline JSON) holding a list of "
                          "{'dump_path', 'pcap_path', 'client_random'?} dicts. "
                          "There is no precedence between this and the "
                          "positional dumps -- supply exactly one")
    lfp.add_argument("--field-id", default=DEFAULT_PAIR_FIELD_ID,
                     help=f"Handshake field to search for (default "
                          f"{DEFAULT_PAIR_FIELD_ID}). List a capture's ids with "
                          f"'inspect-pcap --fields'; only searchable ones are "
                          f"accepted")
    lfp.add_argument("--view", choices=VIEW_CHOICES, default=None,
                     help="Byte view to search (default: the format's own — "
                          "'raw' for raw dumps, 'vas' for .msl)")
    lfp.add_argument("--max-offsets", type=int, default=DEFAULT_MAX_KEY_OFFSETS,
                     help=f"Offsets RETURNED per dump (default "
                          f"{DEFAULT_MAX_KEY_OFFSETS}); hit_count stays the "
                          f"true total either way")
    lfp.add_argument("--pcap-max-records", type=int, default=None,
                     help="Cap the encrypted application-data records each "
                          "direction contributes when the capture is parsed")
    lfp.add_argument("--pcap-max-challenges", type=int, default=None,
                     help="Cap the total decryption challenges kept ACROSS all "
                          "sessions when the capture is parsed")
    lfp.add_argument("-o", "--output", help="Output JSON file")
    lfp.add_argument("-v", "--verbose", action="store_true")
