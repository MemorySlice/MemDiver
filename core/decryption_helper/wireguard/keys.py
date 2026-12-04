"""Load the WireGuard transport keys of a MemDiver key export, per receiver index.

Supported exports: the ``*.wg-transport.json`` transport-key file that the
``linux.wireguard`` and ``memdiver.wireguard_go`` plugins write with their key
log, and the JSON export of ``memdiver.wireguard_go`` (its send and receive
rows). A type-4 message carries the RECEIVER's index: the receiver's receive
key (its local index) and the sender's send key (its remote index) both open it.
"""

from __future__ import annotations

import base64
import collections
import json
from typing import Dict, List, Optional

from .errors import NOT_A_KEY_EXPORT, NOT_JSON, WIRESHARK_KEY_LOG, KeyExportError

KeysByReceiver = Dict[int, List[bytes]]


def load_key_export(path) -> KeysByReceiver:
    """``{receiver index: [32-byte key, ...]}`` from a MemDiver WireGuard key export."""
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _not_json_error(path, raw) from None
    keys = keys_by_receiver(document)
    if keys is None:
        raise KeyExportError("%s: not a MemDiver WireGuard key export" % path,
                             code=NOT_A_KEY_EXPORT, path=path)
    return keys


def _not_json_error(path, raw: bytes) -> KeyExportError:
    if b"LOCAL_STATIC_PRIVATE_KEY" in raw or b"keylog" in raw[:200]:
        return KeyExportError(
            "%s is the Wireshark key log, which holds no transport keys; pass the "
            "*.wg-transport.json written next to it" % path, code=WIRESHARK_KEY_LOG, path=path)
    return KeyExportError("%s: not JSON" % path, code=NOT_JSON, path=path)


def keys_by_receiver(document) -> Optional[KeysByReceiver]:
    """Keys per receiver index, or None when ``document`` is no supported export."""
    if isinstance(document, dict) and isinstance(document.get("keypairs"), list):
        return _transport_keys(document["keypairs"])
    if isinstance(document, list) and all(isinstance(e, dict) and "rows" in e for e in document):
        return _wireguard_go_row_keys(row for entry in document for row in entry["rows"])
    return None


def _transport_keys(keypairs) -> KeysByReceiver:
    keys = collections.defaultdict(list)
    for pair in keypairs:
        for key_name, index_name in (("recv_key", "local_index"), ("send_key", "remote_index")):
            if pair.get(key_name) and pair.get(index_name) is not None:
                keys[int(pair[index_name])].append(base64.b64decode(pair[key_name]))
    return dict(keys)


def _wireguard_go_row_keys(rows) -> KeysByReceiver:
    keys = collections.defaultdict(list)
    for row in rows:
        index_name = {"receive": "local_index", "send": "remote_index"}.get(row.get("kind"))
        if index_name and row.get("key_b64") and row.get(index_name) is not None:
            keys[int(row[index_name])].append(base64.b64decode(row["key_b64"]))
    return dict(keys)
