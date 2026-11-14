"""The ``derived-state`` format oracle (R9b): a key proven by its own derived state in memory.

Every chain/encoding has a positive case; every chain a one-bit-off decoy and an
absent case, both ``error`` + ``undecided`` (a plugin shows ``unverified``), NEVER
``rejected``. The inlined copy is run in an isolated ``python -I`` subprocess with
``memdiver`` and the crypto libraries poisoned.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import subprocess
import sys

import pytest

from memdiver.oracles import get_format, list_formats, missing_contract, verdict_from
from memdiver.oracles.embed import BUNDLE_SOURCES_NAME, inline_module, render_bundle
from memdiver.oracles.formats import derived_state as ds
from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate

get_format(ds.KIND)  # binds the primitives into ds (the registry does it on discovery)

KEY = hashlib.sha256(b"derived-state key").digest()
MEMORY_SIZE = 1 << 16
SITE = 0x2000  # where the candidate key sits
STATE_SITE = 0x8000  # where derived state is planted when it is not next to the key


def _flip(key: bytes) -> bytes:
    return bytes([key[0] ^ 1]) + key[1:]


def _memory(*placed) -> bytes:
    """Random filler with ``(offset, bytes)`` pieces written over it."""
    data = bytearray(os.urandom(MEMORY_SIZE))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def _finder(data: bytes):
    def find(needle):
        hits, pos = [], data.find(needle)
        while pos != -1 and len(hits) < 16:
            hits.append(pos)
            pos = data.find(needle, pos + 1)
        return hits
    return find


def _verify(chain: str, candidate: bytes, data: bytes, offset=SITE, **params):
    oracle = get_format(ds.KIND).build_oracle(dict(params, chain=chain), b"")
    return oracle.verify(candidate, {"find": _finder(data), "offset": offset})


def _assert_proven(verdict, chain, encoding):
    assert verdict["status"] == "proven", verdict
    assert verdict["detail"].startswith("derived-state:%s:" % chain), verdict
    assert encoding in verdict["derived"]["encodings"], verdict


def _assert_unverified(verdict):
    assert verdict["status"] == "error", verdict
    assert verdict["detail"].startswith(ds.NO_STATE), verdict
    assert verdict.get("undecided") is True


def _midstate_bytes(states, order, word_bytes):
    return [hkdf_midstate.pack_state(s, order, word_bytes) for s in states]


def _gocryptfs_keys(master: bytes):
    prk = hmac.new(bytes(32), master, hashlib.sha256).digest()
    return prk, [hkdf_midstate.hkdf_expand(prk, info.encode(), 32, "sha256")
                 for info in ds.GOCRYPTFS_INFOS]


# -- registry / contract ----------------------------------------------------------------

def test_registered_with_the_full_contract_and_no_sample():
    module = get_format(ds.KIND)
    assert ds.KIND in list_formats()
    assert missing_contract(module) == []
    assert module.SAMPLE_KIND == "none"
    assert set(module.REQUIRES_PRIMITIVES) == {"aes", "hkdf_midstate", "state_proof"}


def test_sample_only_pins_params_and_round_trips():
    blob = ds.make_sample(chain="hkdf-sha256", infos=["x"], length=16)
    assert KEY not in blob
    oracle = ds.build_oracle({}, blob)
    assert (oracle.chain, oracle.infos, oracle.length) == ("hkdf-sha256", ("x",), 16)
    assert ds.build_oracle({"chain": "aes"}, blob).chain == "aes"  # params win


@pytest.mark.parametrize("chain", ["sha1", "aes:x", "hmac-sha256:info", ""])
def test_bad_chain_fails_fast(chain):
    with pytest.raises(ValueError):
        ds.build_oracle({"chain": chain}, b"")


# -- aes --------------------------------------------------------------------------------

@pytest.mark.parametrize("length", [16, 24, 32])
def test_aes_schedule_right_after_the_key_counts(length):
    """The schedule FOLLOWING the key starts at offset + len(key): that is the proof."""
    key = KEY[:length]
    verdict = _verify("aes", key, _memory((SITE, aes.expand_key(key))))
    _assert_proven(verdict, "aes", "natural")
    assert verdict["derived"]["hits"] == {"natural": 1}


def test_aes_word_swapped_schedule_elsewhere():
    """libtomcrypt (dropbear): the word-swapped schedule, far from a natural key copy."""
    data = _memory((SITE, KEY), (STATE_SITE, aes.swap_words(aes.expand_key(KEY))))
    _assert_proven(_verify("aes", KEY, data), "aes", "word-swapped")


def test_aes_candidate_that_is_itself_word_swapped():
    """dropbear keeps no natural key: the located candidate is rk[0..7] (swapped)."""
    swapped_schedule = aes.swap_words(aes.expand_key(KEY))
    data = _memory((SITE, swapped_schedule))
    _assert_proven(_verify("aes", swapped_schedule[:32], data), "aes", "swapped-candidate")


def test_aes_one_bit_off_decoy_is_unverified_never_rejected():
    data = _memory((SITE, aes.expand_key(KEY)))
    _assert_unverified(_verify("aes", _flip(KEY), data))


def test_aes_absent_is_unverified():
    _assert_unverified(_verify("aes", KEY, _memory((SITE, KEY))))


@pytest.mark.parametrize("length", [16, 24, 32])
@pytest.mark.parametrize("swapped", [False, True])
def test_aes_recurrence_over_a_whole_schedule(length, swapped):
    schedule = aes.expand_key(KEY[:length])
    schedule = aes.swap_words(schedule) if swapped else schedule
    oracle = ds.build_oracle({"chain": "aes"}, b"")
    verdict = oracle.verify(schedule, {})  # no find needed
    assert verdict["status"] == "proven"
    assert verdict["detail"] == "derived-state:aes-recurrence:%s" % (
        "word-swapped" if swapped else "natural")


def test_aes_recurrence_one_bit_off_is_unverified():
    schedule = bytearray(aes.expand_key(KEY))
    schedule[100] ^= 1
    _assert_unverified(ds.build_oracle({"chain": "aes"}, b"").verify(bytes(schedule), {}))


# -- hmac -------------------------------------------------------------------------------

@pytest.mark.parametrize("order,encoding", [("little", "le"), ("big", "be")])
@pytest.mark.parametrize("pad", [0, 1])  # ipad alone, opad alone
def test_hmac_sha256_midstates(order, encoding, pad):
    """OpenSSL keeps both midstates as LE words (R0f 8/8); each alone is a proof."""
    needle = _midstate_bytes(hkdf_midstate.hmac_sha256_midstates(KEY), order, 4)[pad]
    _assert_proven(_verify("hmac-sha256", KEY, _memory((STATE_SITE, needle))),
                   "hmac-sha256", encoding)


@pytest.mark.parametrize("order,encoding", [("little", "le"), ("big", "be")])
def test_hmac_sha512_midstates(order, encoding):
    key = hashlib.sha512(KEY).digest()
    needles = _midstate_bytes(hkdf_midstate.midstates_from_key(key), order, 8)
    data = _memory((STATE_SITE, needles[0]), (STATE_SITE + 0x200, needles[1]))
    verdict = _verify("hmac-sha512", key, data)
    _assert_proven(verdict, "hmac-sha512", encoding)
    assert verdict["derived"]["hits"] == {encoding: 2}


@pytest.mark.parametrize("chain,word_bytes,states", [
    ("hmac-sha256", 4, hkdf_midstate.hmac_sha256_midstates),
    ("hmac-sha512", 8, hkdf_midstate.midstates_from_key)])
def test_hmac_one_bit_off_and_absent_are_unverified(chain, word_bytes, states):
    needles = _midstate_bytes(states(KEY), "little", word_bytes)
    data = _memory((STATE_SITE, needles[0] + needles[1]))
    _assert_unverified(_verify(chain, _flip(KEY), data))
    _assert_unverified(_verify(chain, KEY, _memory((SITE, KEY))))  # dropbear: no midstates


# -- hkdf-sha256 (gocryptfs) ------------------------------------------------------------

@pytest.mark.parametrize("which,encoding", [
    ("prk-le", "prk-le"), ("prk-be", "prk-be"), ("content", "key0-raw"),
    ("eme", "key1-raw"), ("content-schedule", "key0-natural"),
    ("eme-swapped", "key1-word-swapped")])
def test_hkdf_chain_each_link(which, encoding):
    prk, (content, eme) = _gocryptfs_keys(KEY)
    states = hkdf_midstate.hmac_sha256_midstates(prk)
    planted = {
        "prk-le": _midstate_bytes(states, "little", 4)[0],
        "prk-be": _midstate_bytes(states, "big", 4)[1],
        "content": content, "eme": eme,
        "content-schedule": aes.expand_key(content)[32:64],
        "eme-swapped": aes.swap_words(aes.expand_key(eme))[32:64],
    }[which]
    _assert_proven(_verify("hkdf-sha256", KEY, _memory((STATE_SITE, planted))),
                   "hkdf-sha256", encoding)


def test_hkdf_info_suffix_selects_one_info():
    _prk, (_content, eme) = _gocryptfs_keys(KEY)
    verdict = _verify("hkdf-sha256:EME filename encryption", KEY, _memory((STATE_SITE, eme)))
    _assert_proven(verdict, "hkdf-sha256", "key0-raw")
    oracle = ds.build_oracle({"chain": "hkdf-sha256:EME filename encryption"}, b"")
    assert oracle.infos == ("EME filename encryption",)


def test_hkdf_one_bit_off_and_absent_are_unverified():
    prk, (content, eme) = _gocryptfs_keys(KEY)
    data = _memory((STATE_SITE, content + eme + aes.expand_key(content)))
    _assert_unverified(_verify("hkdf-sha256", _flip(KEY), data))
    _assert_unverified(_verify("hkdf-sha256", KEY, _memory((SITE, KEY))))


# -- never rejected / ctx handling --------------------------------------------------------

@pytest.mark.parametrize("chain", ["aes", "hmac-sha256", "hmac-sha512", "hkdf-sha256"])
def test_no_candidate_is_ever_rejected(chain):
    data = _memory()
    for _ in range(8):
        verdict = _verify(chain, os.urandom(32), data)
        assert verdict["status"] != "rejected"
        assert verdict_from(verdict, ds.KIND).status == "error"


def test_hits_inside_the_candidates_own_bytes_do_not_count():
    assert ds.foreign_hits([10, 20, 42], 4, 10, 32) == [42]
    assert ds.foreign_hits([10], 4, None, 32) == [10]


def test_without_find_it_is_a_plain_error_not_undecided():
    verdict = ds.build_oracle({"chain": "aes"}, b"").verify(KEY, {})
    assert verdict["status"] == "error" and not verdict.get("undecided")
    assert "find" in verdict["detail"]


def test_malformed_candidate_and_wrong_length_are_errors():
    oracle = ds.build_oracle({"chain": "aes"}, b"")
    assert oracle.verify(None, {"find": _finder(b"")})["status"] == "error"
    assert oracle.verify(KEY[:20], {"find": _finder(b"")})["status"] == "error"


def test_missing_primitive_is_an_error(monkeypatch):
    monkeypatch.setattr(ds, "aes", None, raising=False)
    verdict = ds.build_oracle({"chain": "aes"}, b"").verify(KEY, {"find": _finder(b"")})
    assert verdict["status"] == "error" and "aes" in verdict["detail"]


# -- inlined copy ---------------------------------------------------------------------------

_INLINED_SCRIPT = """\
import sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("derived-state", {sources})
aes = fmt.aes
key = bytes(range(32))
data = bytes(4096) + key + aes.expand_key(key)[32:] + bytes(4096)

def find(needle):
    hits, pos = [], data.find(needle)
    while pos != -1:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits

oracle = fmt.build_oracle({{"chain": "aes"}}, b"")
good = oracle.verify(key, {{"find": find, "offset": 4096}})
bad = oracle.verify(bytes([1]) + key[1:], {{"find": find, "offset": 4096}})
print(good["status"], good["detail"].split(";")[0], bad["status"], bad.get("undecided"))
"""


def test_inlined_bundle_proves_in_an_isolated_subprocess(tmp_path):
    bundle = render_bundle([inline_module(get_format(ds.KIND))])
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    script = tmp_path / "run.py"
    script.write_text(_INLINED_SCRIPT.format(sources=BUNDLE_SOURCES_NAME), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["proven", "derived-state:aes:natural", "error", "True"]


def test_import_time_constants_equal_the_state_proof_primitive():
    """derived_state's copies (needed for CANDIDATE_LENGTHS before binding) never drift."""
    from memdiver.vol3plugins.linux.secrets import state_proof
    for name in ("AES_KEY_LENGTHS", "AES_SCHEDULE_LENGTHS", "SCHEDULE_NEEDLE_BYTES"):
        assert getattr(ds, name) == getattr(state_proof, name)
        assert ds._shared(name) is getattr(state_proof, name)


def test_proven_detail_comes_from_the_shared_helper():
    verdict = ds.DerivedStateOracle({"chain": "aes"})._judge({"word-swapped": 2, "natural": 1})
    assert verdict["detail"] == "derived-state:aes:natural+word-swapped; 3 hit(s)"
    assert verdict["derived"] == {"chain": "aes", "encodings": ["natural", "word-swapped"],
                                  "hits": {"word-swapped": 2, "natural": 1}}
