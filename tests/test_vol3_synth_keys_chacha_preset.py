"""The ``ssh`` keys_kind preset by key length (G3b).

A 64-byte ``enc`` key is a chacha20-poly1305@openssh.com key (K_2 || K_1): its list is
derived-state ``chacha20-keystream`` then packet-residue ``ssh`` (mode P). Every other
length, an unknown length and every ``mac`` key keep today's lists.
"""

from __future__ import annotations

import pytest

from memdiver.app import vol3_synth_keys as sk

AES_ENC = [("derived-state", {"chain": "aes"}), ("packet-residue", {"protocol": "ssh"})]
CHACHA_ENC = [("derived-state", {"chain": "chacha20-keystream"}),
              ("packet-residue", {"protocol": "ssh"})]
MAC = [("derived-state", {"chain": "hmac-sha256"}), ("packet-residue", {"protocol": "ssh"})]


def _kinds(entry):
    (spec,) = sk.parse_keys([entry], keys_kind="ssh", oracle_kind="", oracle_params=None)
    return [(o.kind, dict(o.params)) for o in spec.oracles]


@pytest.mark.parametrize("entry,expected", [
    ({"label": "enc_c2s", "key_hex": "ab" * 64}, CHACHA_ENC),
    ({"label": "enc_s2c", "key_hex": ["ab" * 64, "cd" * 64]}, CHACHA_ENC),
    ({"label": "enc_c2s", "key_hex": " ".join(["ab"] * 64)}, CHACHA_ENC),
    ({"label": "enc_c2s", "hit": {"offset": 0, "length": 64}}, CHACHA_ENC),
    ({"label": "enc_c2s", "key_hex": "ab" * 32}, AES_ENC),
    ({"label": "enc_c2s", "key_hex": "ab" * 16}, AES_ENC),
    ({"label": "enc_c2s", "hit": {"offset": 0, "length": 32}}, AES_ENC),
    ({"label": "enc_c2s", "hit": {"offset": 0}}, AES_ENC),
    ({"label": "enc_c2s", "key_hex": "not hex"}, AES_ENC),
    ({"label": "mac_c2s", "key_hex": "ab" * 64}, MAC),
])
def test_the_ssh_enc_preset_follows_the_key_length(entry, expected):
    assert _kinds(entry) == expected


def test_own_oracles_still_beat_the_length_preset():
    entry = {"label": "enc_c2s", "key_hex": "ab" * 64, "oracle_kind": "packet-residue"}
    assert _kinds(entry) == [("packet-residue", {})]


def test_the_static_presets_are_unchanged():
    assert sk.KEYS_KIND_PRESETS["ssh"]["enc"][0] == {"kind": "derived-state",
                                                    "params": {"chain": "aes"}}
    assert sk.length_preset("ssh", "enc", 64)[0]["params"] == {"chain": "chacha20-keystream"}
    assert sk.length_preset("ssh", "enc", 32) is None
