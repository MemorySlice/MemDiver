"""Check one generated plugin with four SSH key labels.

Train on three v2b sessions and check the held-out session.
Run the same plugin on v2c to check the labels and proof
types with different addresses and keys. The OpenSSH result
uses derived-state checks. The dropbear result uses derived
state for encryption and packet evidence for its MAC keys.

Set ``MEMDIVER_SECRETS_CORPUS`` and install stock Volatility to
run the capture tests.
"""

from __future__ import annotations

import pytest

from memdiver.app.vol3_synth_keys import detail_labels
from memdiver.services import synthesize_vol3_plugin
from memdiver.vol3plugins.linux.secrets import aes
from tests.test_vol3_synth_pointer_path_corpus import (  # noqa: F401 - fixture
    DROPBEAR_HELD,
    DROPBEAR_LEARN,
    OPENSSH_HELD,
    OPENSSH_LEARN,
    OPENSSH_V2C,
    SSH_KINDS,
    V2B,
    V2C,
    _have,
    _key,
    _rows,
    _stock_vol,
    _views,
    pytestmark,
    work,
)

DROPBEAR_V2C = (11647, 11662, 11675, 11685)
LEARN = {"dropbear": DROPBEAR_LEARN, "openssh": OPENSSH_LEARN}
HELD = {"dropbear": DROPBEAR_HELD, "openssh": OPENSSH_HELD}
V2C_PIDS = {"dropbear": DROPBEAR_V2C, "openssh": OPENSSH_V2C}
#: The oracle (and Detail start) that proves each key; the rest of its list never runs.
EXPECTED = {
    "dropbear": {"enc_c2s": "derived-state:aes", "enc_s2c": "derived-state:aes",
                 "mac_c2s": "packet-residue:A", "mac_s2c": "packet-residue:C"},
    "openssh": {"enc_c2s": "derived-state:aes", "enc_s2c": "derived-state:aes",
                "mac_c2s": "derived-state:hmac-sha256", "mac_s2c": "derived-state:hmac-sha256"},
}


def _in_memory(stem: str, group: str, pid: int, kind: str) -> str:
    """The key as the process keeps it: dropbear's enc keys are word-swapped (``rk[]``)."""
    key = bytes.fromhex(_key(stem, pid, kind))
    return (aes.swap_words(key) if group == "dropbear" and kind.startswith("enc") else key).hex()


def _synth(work, group: str) -> dict:
    case = work / f"case_r4d_{group}"
    case.mkdir(exist_ok=True)
    held = HELD[group]
    keys = [{"label": kind, "key_hex": [_in_memory(V2B, group, p, kind) for p in LEARN[group]],
             "full_image_key_hex": _in_memory(V2B, group, held, kind)} for kind in SSH_KINDS]
    return synthesize_vol3_plugin(
        dump_paths=_views(work, LEARN[group]), name=f"memdiver_r4d_{group}", keys=keys,
        keys_kind="ssh", case_dir=str(case), vol_bin=_stock_vol(), verify_on=(),
        prove_pids=[held], symbol_dirs=[str(work / V2B)])


@pytest.fixture(scope="module")
def plugins(work):
    return {group: _synth(work, group) for group in LEARN}


def _proven(rows, pid, kind):
    return [r for r in rows if r["Scope"] == f"process:{pid}"
            and kind in detail_labels(r["Detail"]) and r["Proven"].startswith("oracle:")]


def _check(rows, stem, group, pid):
    for kind in SSH_KINDS:
        proven = _proven(rows, pid, kind)
        assert proven, (group, pid, kind)
        assert all(r["KeyHex"] == _in_memory(stem, group, pid, kind) for r in proven), \
            (group, pid, kind)
        assert all(r["Detail"].startswith(f"via pointer_path; path {kind}; "
                                          f"{EXPECTED[group][kind]}") for r in proven), \
            [r["Detail"][:120] for r in proven]


@pytest.mark.parametrize("group", ("dropbear", "openssh"))
def test_all_four_keys_of_the_held_out_session_are_proven_by_one_plugin(plugins, work, group):
    result = plugins[group]
    assert result["keys"]["labels"] == list(SSH_KINDS) and result["keys"]["refused"] == {}
    (verdict,) = [v for v in result["verdicts"] if v.get("pid") == HELD[group]]
    assert verdict["proven"] and verdict["held_out"] and verdict["pid_scope"] == "process"
    assert all(verdict["labels"][kind]["proven"] for kind in SSH_KINDS), verdict["labels"]
    rows = _rows(work, V2B, result, [HELD[group]], "--show-unverified", "--oracle-budget", "600")
    _check(rows, V2B, group, HELD[group])


@pytest.mark.skipif(not _have(V2C), reason="capture v2c (LA57) is not in the corpus")
@pytest.mark.parametrize("group", ("dropbear", "openssh"))
def test_the_v2b_plugin_proves_all_four_keys_of_every_v2c_session(plugins, work, group):
    rows = _rows(work, V2C, plugins[group], V2C_PIDS[group], "--oracle-budget", "600")
    for pid in V2C_PIDS[group]:
        _check(rows, V2C, group, pid)
