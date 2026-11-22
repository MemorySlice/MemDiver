"""CLI parsers: gen-kem-key / import / import-dir / verify / experiment.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_import_verify_parsers`` adds them to the top-level subparsers in their
historical order.
"""

from pathlib import Path

from .._shared import (
    VIEW_CHOICES,
    _decrypt_parent_parser,
    _region_selection_parent_parser,
    add_force_memory_argument,
)
from ..import_keys import decrypt_output_parent_parser


def add_import_verify_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    # gen-kem-key
    gk = sub.add_parser(
        "gen-kem-key",
        help="Generate a KEM keypair for encrypted-MSL recipients (spec §10.4)",
    )
    gk.add_argument("--mechanism", required=True,
                    choices=["X25519", "ML-KEM-768", "ML-KEM-1024",
                             "X25519+ML-KEM-768"],
                    help="Key encapsulation mechanism")
    gk.add_argument("--public-out", required=True,
                    help="Output path for the recipient public key")
    gk.add_argument("--private-out", required=True,
                    help="Output path for the recipient private key "
                         "(use later via --kem-key-file)")
    gk.add_argument("-v", "--verbose", action="store_true")
    # import
    im = sub.add_parser(
        "import", help="Import a dump (raw .dump, ELF core, or minidump) to .msl",
        parents=[_region_selection_parent_parser(), _decrypt_parent_parser(),
                 decrypt_output_parent_parser()])
    im.add_argument("dump_file", help="Dump file path (.dump/.core/.dmp)")
    im.add_argument("-o", "--output", help="Output .msl file path")
    im.add_argument("--pid", type=int, default=0, help="Process ID")
    im.add_argument("--keylog", help="Keylog file for key hints")
    im.add_argument("--maps", metavar="PATH",
                    help="/proc/<pid>/maps-style memory map of a raw dump "
                         "(splits it into real regions; default: auto-detect "
                         "a .maps sidecar with the same name)")
    im.add_argument("-v", "--verbose", action="store_true")
    # import-dir
    imd = sub.add_parser(
        "import-dir",
        help="Import all dumps (.dump/.dmp/.core, .bin with a .maps "
             "sidecar) in a directory to .msl",
        description="Import all dumps in a directory. Region flags apply to "
                    "every dump; an interactive run prompts ONCE, using the "
                    "first dump's regions, and applies that choice to all.",
        parents=[_region_selection_parent_parser(), _decrypt_parent_parser(),
                 decrypt_output_parent_parser()])
    imd.add_argument("run_dir", help="Run directory path")
    imd.add_argument("-o", "--output-dir", required=True, help="Output directory")
    imd.add_argument("--keylog-filename", default="keylog.csv")
    imd.add_argument("-v", "--verbose", action="store_true")
    # verify
    vr = sub.add_parser("verify", help="Verify candidate key via decryption",
                        parents=[_decrypt_parent_parser()])
    vr.add_argument("dump", help="Dump file path")
    vr.add_argument("--offset", type=lambda x: int(x, 0), required=True,
                    help="Candidate key offset (hex or decimal)")
    vr.add_argument("--length", type=int, default=32, help="Key length (default: 32)")
    vr.add_argument("--ciphertext-hex", required=True, help="Known ciphertext (hex)")
    vr.add_argument("--iv-hex", help="IV (hex, default: 0x00010203...0f)")
    vr.add_argument("--nonce-hex", help="AEAD nonce (hex, for GCM/ChaCha20-Poly1305)")
    vr.add_argument("--aad-hex", help="AEAD associated data (hex, optional)")
    vr.add_argument("--tag-hex", help="AEAD authentication tag (hex, for GCM/ChaCha20-Poly1305)")
    vr.add_argument("--cipher", default="AES-256-CBC", help="Cipher name")
    vr.add_argument("--view", choices=VIEW_CHOICES, default=None,
                    help="Byte view --offset addresses (default: the format's "
                         "own — 'vas' for .msl, the file for flat dumps)")
    vr.add_argument("-o", "--output", help="Output JSON file")
    vr.add_argument("-v", "--verbose", action="store_true")
    # experiment
    ep_exp = sub.add_parser("experiment",
                            help="Run full dump-and-analyze experiment",
                            parents=[_decrypt_parent_parser()])
    ep_exp.add_argument("--target", required=True,
                        help="Target script path (e.g., aes_sample_process.py)")
    ep_exp.add_argument("--num-runs", type=int, default=30,
                        help="Number of dump iterations per tool (default: 30)")
    ep_exp.add_argument("--tools", help="Comma-separated dump tools (default: auto-detect)")
    ep_exp.add_argument("--output-dir", type=Path, default=Path("./experiment_output"),
                        help="Output directory (default: ./experiment_output)")
    ep_exp.add_argument("--convergence", action="store_true",
                        help="Run convergence sweep after dumping")
    ep_exp.add_argument("--max-fp", type=int, default=0,
                        help="FP target for convergence (default: 0)")
    ep_exp.add_argument("--export-format", default="volatility3",
                        choices=["yara", "json", "volatility3"],
                        help="Auto-export format (default: volatility3)")
    ep_exp.add_argument("-o", "--output", help="Output JSON results file")
    ep_exp.add_argument("-v", "--verbose", action="store_true")
    add_force_memory_argument(ep_exp)
