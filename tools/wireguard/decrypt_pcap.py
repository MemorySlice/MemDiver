#!/usr/bin/env python3
"""Decrypt the WireGuard transport packets of a wire capture with keys exported by MemDiver.

Thin wrapper kept for checkouts. The code lives in
``memdiver.core.decryption_helper.wireguard`` (the command line surface in
``memdiver.cli._wireguard_decrypt_pcap``) and the installed command is
``memdiver wireguard decrypt-pcap``. Same arguments, output and exit status::

    python tools/wireguard/decrypt_pcap.py WIRE_CAPTURE KEY_EXPORT -o DECRYPTED_PCAP

See ``tools/wireguard/README.md``.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script dir
sys.dont_write_bytecode = True  # no __pycache__ next to the tool scripts

from _memdiver_import import run  # noqa: E402

if __name__ == "__main__":
    sys.exit(run("memdiver.cli._wireguard_decrypt_pcap"))
