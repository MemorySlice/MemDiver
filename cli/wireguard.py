"""WireGuard decryption CLI: ``memdiver wireguard decrypt-pcap``.

The command runs :mod:`memdiver.core.decryption_helper.wireguard` on the
transport keys that the ``linux.wireguard`` and ``memdiver.wireguard_go``
Volatility 3 plugins export. The arguments are in ``_wireguard_decrypt_args``
(stdlib only), the console output in ``_wireguard_decrypt_pcap``. Output and
exit codes are those of ``tools/wireguard/decrypt_pcap.py``.
"""

import argparse
import sys
from typing import Callable, Dict, Optional


def add_wireguard_parser(sub) -> None:
    """Register the ``wireguard <action>`` group on the top-level subparsers."""
    from . import _wireguard_decrypt_args as cli_args  # stdlib only: no cryptography here

    group = sub.add_parser(
        "wireguard", help="Decrypt captured WireGuard traffic with transport keys from memory")
    actions = group.add_subparsers(dest="wireguard_action")
    cli_args.add_decrypt_arguments(actions.add_parser(
        "decrypt-pcap", help="Decrypt the WireGuard transport packets of a pcap into a new pcap",
        description=cli_args.DESCRIPTION, epilog=cli_args.EPILOG))


def _cmd_wireguard_decrypt_pcap(args: argparse.Namespace) -> int:
    from ._wireguard_decrypt_pcap import decrypt_pcap
    return decrypt_pcap(args.capture, args.key_export, args.output)


_WIREGUARD_HANDLERS: Dict[str, Callable[[argparse.Namespace], int]] = {
    "decrypt-pcap": _cmd_wireguard_decrypt_pcap,
}


def _cmd_wireguard(args: argparse.Namespace) -> int:
    """Dispatch a ``wireguard <action>`` subcommand to its handler."""
    action = getattr(args, "wireguard_action", None) or ""
    handler: Optional[Callable] = _WIREGUARD_HANDLERS.get(action)
    if handler is None:
        print("memdiver wireguard: pick an action: " + ", ".join(_WIREGUARD_HANDLERS),
              file=sys.stderr)
        return 1
    return handler(args)
