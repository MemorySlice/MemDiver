"""Describe a WireGuard decryption run: counts and, when nothing opened, why.

The lines contain counts and receiver indices only, never key material.
"""

from __future__ import annotations

from typing import List, Optional

from .keys import KeysByReceiver
from .transport import DecryptResult

MESSAGE_NAMES = {1: "initiation", 2: "response", 3: "cookie reply", 4: "transport"}


def summary_lines(result: DecryptResult) -> List[str]:
    """Human-readable counts; contains no key material."""
    types = ", ".join("%s %d" % (MESSAGE_NAMES.get(t, "type %d" % t), n)
                      for t, n in sorted(result.message_types.items()))
    lines = ["WireGuard messages: " + (types or "none"),
             "transport packets decrypted: %d of %d (%d keepalive(s))"
             % (result.decrypted, result.transport, result.keepalives)]
    if result.inner_protocols:
        lines.append("inner packets: " + ", ".join(
            "%s %d" % item for item in result.inner_protocols.most_common()))
    for receiver, (total, opened) in sorted(result.by_receiver.items(),
                                            key=lambda item: (-item[1][1], item[0])):
        lines.append("  receiver 0x%08x: %d of %d" % (receiver, opened, total))
    return lines


def diagnosis(result: DecryptResult, keys: KeysByReceiver) -> Optional[str]:
    """Why nothing was decrypted, or None when something was."""
    if result.decrypted:
        return None
    if not keys:
        return "the key export holds no transport key (no proven keypair)"
    if not result.transport:
        return "the capture holds no WireGuard transport message"
    if not set(keys) & set(result.by_receiver):
        return ("no receiver index of the key export occurs in the capture (export: %s); "
                "the keys belong to another session"
                % ", ".join("0x%08x" % index for index in sorted(keys)))
    return "matching receiver indices, but no authentication tag verified"
