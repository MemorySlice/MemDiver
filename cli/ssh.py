"""SSH session decryption CLI: ``memdiver ssh {decrypt-pcap,keyfile,lua-path}``.

The commands run :mod:`memdiver.core.decryption_helper.ssh_decrypt` on the
session keys that the ``memdiver.ssh.SSHKeys`` Volatility 3 plugin exports
with ``--export json``. The arguments are in ``_ssh_decrypt_args`` (stdlib
only), the console output in ``_ssh_decrypt_pcap`` and ``_ssh_keyfile``.
Output and exit codes are those of the ``tools/ssh/`` scripts.
"""

import argparse
import sys
from typing import Callable, Dict, Optional

from ._shared import emit, output_parent_parser


def add_ssh_parser(sub) -> None:
    """Register the ``ssh <action>`` group on the top-level subparsers."""
    from . import _ssh_decrypt_args as cli_args  # stdlib only: no cryptography at parser build

    group = sub.add_parser(
        "ssh", help="Decrypt captured SSH sessions with session keys from memory")
    actions = group.add_subparsers(dest="ssh_action")
    cli_args.add_decrypt_arguments(actions.add_parser(
        "decrypt-pcap", help="Decrypt the SSH sessions of a pcap into a plaintext listing",
        description=cli_args.DECRYPT_DESCRIPTION))
    cli_args.add_keyfile_arguments(actions.add_parser(
        "keyfile", help="Write the key file of the Wireshark Lua dissector",
        description=cli_args.KEYFILE_DESCRIPTION))
    lua = actions.add_parser(
        "lua-path", parents=[output_parent_parser()],
        help="Print the installed Wireshark Lua dissector path (for -X lua_script:)",
        description="Prints the bare absolute path, so "
                    "`tshark -X lua_script:\"$(memdiver ssh lua-path)\" ...` works; "
                    "--json (or -o FILE) gives the JSON payload instead.")
    lua.add_argument("--json", action="store_true",
                     help="Print the JSON payload instead of the bare path")


def _cmd_ssh_decrypt_pcap(args: argparse.Namespace) -> int:
    from ._ssh_decrypt_pcap import decrypt_pcap
    return decrypt_pcap(args.keys, args.pcap, args.out)


def _cmd_ssh_keyfile(args: argparse.Namespace) -> int:
    from ._ssh_keyfile import write_keyfile
    return write_keyfile(args.keys, args.pcap, args.out)


def _cmd_ssh_lua_path(args: argparse.Namespace) -> int:
    from memdiver.core.decryption_helper.ssh_decrypt import lua_path
    path = str(lua_path())
    if args.json or args.output:
        return emit(args, {"path": path})
    print(path)  # the bare path is the documented `-X lua_script:"$(...)"` contract
    return 0


_SSH_HANDLERS: Dict[str, Callable[[argparse.Namespace], int]] = {
    "decrypt-pcap": _cmd_ssh_decrypt_pcap,
    "keyfile": _cmd_ssh_keyfile,
    "lua-path": _cmd_ssh_lua_path,
}


def _cmd_ssh(args: argparse.Namespace) -> int:
    """Dispatch an ``ssh <action>`` subcommand to its handler."""
    handler: Optional[Callable] = _SSH_HANDLERS.get(getattr(args, "ssh_action", None) or "")
    if handler is None:
        print("memdiver ssh: pick an action: " + ", ".join(_SSH_HANDLERS), file=sys.stderr)
        return 1
    return handler(args)
