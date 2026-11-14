"""Built-in referee column specs for MemDiver's own Volatility 3 plugins.

Data, not logic: each entry says how the rows of one plugin map onto the
``memdiver-secrets-gt/1`` sidecar of a capture (see :mod:`memdiver.engine.vol3_referee`
for the spec format). A ``.py`` module rather than ``.json`` because the repo's
blanket ``*.json`` gitignore silently drops new JSON files.

Keys are vol plugin names. The claims mirror what the corpus gate
(``tests/test_vol3plugins_corpus_gate.py``) asserts, so a referee run of these
plugins scores the same recall / false rows the gate checks.
"""

from __future__ import annotations

from typing import Any, Dict

#: ``linux.dmcrypt`` (C-DM1/C-DM2): the volume key of every device, proven.
DMCRYPT: Dict[str, Any] = {
    "plugin_args": ["--verbose"],
    "claims": [{
        "name": "dmcrypt_volume_key",
        "secret_path": "dmcrypt[*].volume_key_hex",  # nosec B105 - a sidecar path, not a password
        "match": "hex_equal",
        "row_key_column": "Key",
        "proven_column": "Status",
        "proven_values": ["proven"],
    }],
}

#: ``linux.wireguard`` (C-WG1): the interfaces' private keys (base64 both sides), proven.
WIREGUARD: Dict[str, Any] = {
    "claims": [{
        "name": "wireguard_private_key",
        "secret_path": "wireguard[*].private_key_b64",  # nosec B105 - a sidecar path, not a password
        "match": "hex_equal",
        "encoding": "base64",
        "row_key_column": "LocalPrivate",
        "proven_column": "Status",
        "proven_values": ["proven"],
    }],
}

#: ``memdiver.ssh`` (C-SSH2): the libssh client's Tier A keys A-F, run with ``--pid <client pid>``.
SSH: Dict[str, Any] = {
    "plugin_args": ["--pid", "@gt:ssh_tier_a[*].pid"],
    "claims": [{
        "name": "ssh_tier_a_key",
        "secret_path": "ssh_tier_a[*].keys.*",  # nosec B105 - a sidecar path, not a password
        "match": "hex_equal",
        "row_key_column": "KeyHex",
        "proven_column": "Proven",
        "proven_values": ["oracle:ssh-kdf-consistency"],
    }],
}

#: The in-repo synthesized gocryptfs plugin (``samples/plugins``): the master key, oracle-proven.
GOCRYPTFS_SAMPLE: Dict[str, Any] = {
    "plugin_file": "samples/plugins/memdiver_gocryptfs.py",
    "claims": [{
        "name": "gocryptfs_master_key",
        "secret_path": "gocryptfs[*].master_key_hex",  # nosec B105 - a sidecar path, not a password
        "match": "hex_equal",
        "row_key_column": "KeyHex",
        "proven_column": "Proven",
        "proven_values": ["oracle:gocryptfs-gcm"],
    }],
}

#: ``memdiver.page_sharing --patched-code`` (C-PATCH1): the hook and int3 pages, by (pid, page VA).
PATCHED_CODE: Dict[str, Any] = {
    "plugin_args": ["--patched-code"],
    "claims": [{
        "name": "patched_code_page",
        "secret_path": "patched_code[*]",  # nosec B105 - a sidecar path, not a password
        "secret_where": {"role": ["hook", "int3"]},
        "match": "pid_va",
        "secret_pid": "pid",  # nosec B105 - a sidecar path, not a password
        "secret_va": "page_va",  # nosec B105 - a sidecar path, not a password
        "row_pid_column": "PID",
        "row_va_column": "PageVA",
        "proven_column": "Verdict",
        "proven_values": ["patched"],
    }],
}

BUILTIN_SPECS: Dict[str, Dict[str, Any]] = {
    "linux.dmcrypt": DMCRYPT,
    "linux.wireguard": WIREGUARD,
    "memdiver.ssh": SSH,
    "memdiver_gocryptfs.MemDiverSynthGocryptfs": GOCRYPTFS_SAMPLE,
    "memdiver.page_sharing": PATCHED_CODE,
}
