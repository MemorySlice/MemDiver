#!/usr/bin/env python3
"""Decrypt captured SSH sessions with the session keys memdiver.ssh exported.

Thin wrapper kept for checkouts. The code lives in
``memdiver.core.decryption_helper.ssh_decrypt`` (the command line surface in
``memdiver.cli._ssh_decrypt_pcap``) and the installed command is
``memdiver ssh decrypt-pcap``. Usage::

    python -I tools/ssh/decrypt_ssh_session_keys.py <ssh_keys.json> <ssh_lo.pcap> \\
        --out <listing.txt>

See ``tools/ssh/README.md``.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script dir
sys.dont_write_bytecode = True  # no __pycache__ next to the tool scripts

from _memdiver_import import run  # noqa: E402

if __name__ == "__main__":
    sys.exit(run("memdiver.cli._ssh_decrypt_pcap"))
