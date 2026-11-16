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
    assert set(module.REQUIRES_PRIMITIVES) == {"aes", "hkdf_midstate", "state_proof",
                                               "chacha", "chacha_state_proof"}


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


# -- chacha20-keystream (G2) ------------------------------------------------------------------
# Contexts come from the primitive's tests (independent ChaCha20 via ``cryptography``).

import tests.test_vol3plugins_chacha_state_proof as chacha_fx  # noqa: E402

CHACHA = "chacha20-keystream"


def _chacha_memory(k2=True, k1=True, k2_layout="openssl"):
    placed = []
    if k2:
        placed.append((0x1000, chacha_fx.openssl_ctx(chacha_fx.K2, 1, chacha_fx.ref_block(chacha_fx.K2, 1))
                       if k2_layout == "openssl" else chacha_fx.libtomcrypt_ctx(chacha_fx.K2, 12, 48)))
    if k1:
        placed.append((0x4000, chacha_fx.libtomcrypt_ctx(chacha_fx.K1, 12, 60)
                       if k2_layout != "openssl" else
                       chacha_fx.openssl_ctx(chacha_fx.K1, 0, chacha_fx.ref_block(chacha_fx.K1, 0), 4)))
    return _memory(*placed)


def _chacha_verify(candidate, data, **ctx):
    oracle = get_format(ds.KIND).build_oracle({"chain": CHACHA}, b"")
    base = {"find": _finder(data), "read": chacha_fx.reader(data)}
    base.update(ctx)
    return oracle.verify(candidate, base)


@pytest.mark.parametrize("layout, detail", [
    ("openssl", "derived-state:chacha20-keystream:openssl-prov"),
    ("libtomcrypt", "derived-state:chacha20-keystream:libtomcrypt")])
def test_chacha_ssh_key_proven_when_both_halves_are(layout, detail):
    verdict = _chacha_verify(chacha_fx.KEY64, _chacha_memory(k2_layout=layout))
    assert verdict["status"] == "proven", verdict
    assert verdict["detail"] == detail
    assert sorted(verdict["derived"]["halves"]) == ["K1", "K2"]
    assert all(verdict["derived"]["halves"][h] for h in ("K1", "K2"))
    assert verdict_from(verdict, ds.KIND).status == "proven"


def test_chacha_32_byte_key_is_one_half():
    verdict = _chacha_verify(chacha_fx.K2, _chacha_memory(k1=False))
    assert verdict["status"] == "proven" and list(verdict["derived"]["halves"]) == ["key"]


@pytest.mark.parametrize("k2, k1", [(True, False), (False, True), (False, False)])
def test_chacha_a_missing_half_is_unverified_never_rejected(k2, k1):
    verdict = _chacha_verify(chacha_fx.KEY64, _chacha_memory(k2, k1))
    _assert_unverified(verdict)
    assert [bool(verdict["derived"]["halves"][h]) for h in ("K2", "K1")] == [k2, k1]


def test_chacha_one_bit_off_key_is_unverified():
    _assert_unverified(_chacha_verify(_flip(chacha_fx.KEY64), _chacha_memory()))
    off_k1 = chacha_fx.KEY64[:32] + _flip(chacha_fx.KEY64[32:])
    _assert_unverified(_chacha_verify(off_k1, _chacha_memory()))


def test_chacha_random_candidates_are_never_rejected():
    data = _chacha_memory()
    for length in (32, 64):
        verdict = _chacha_verify(os.urandom(length), data)
        _assert_unverified(verdict)
        assert verdict_from(verdict, ds.KIND).status == "error"


def test_chacha_reads_through_readable_runs_when_read_is_absent():
    data = _chacha_memory()
    oracle = ds.build_oracle({"chain": CHACHA}, b"")
    verdict = oracle.verify(chacha_fx.KEY64, {"find": _finder(data),
                                              "readable": lambda: [(0, data)]})
    assert verdict["status"] == "proven", verdict


def test_chacha_without_memory_or_with_a_bad_length_is_a_plain_error():
    oracle = ds.build_oracle({"chain": CHACHA}, b"")
    for ctx in ({}, {"find": _finder(b"")}):
        verdict = oracle.verify(chacha_fx.KEY64, ctx)
        assert verdict["status"] == "error" and not verdict.get("undecided")
    for candidate in (None, b"", bytes(48)):
        verdict = oracle.verify(candidate, {"find": _finder(b""), "read": chacha_fx.reader(b"")})
        assert verdict["status"] == "error" and not verdict.get("undecided")


def test_chacha_missing_primitive_is_an_error(monkeypatch):
    monkeypatch.setattr(ds, "chacha_state_proof", None, raising=False)
    verdict = _chacha_verify(chacha_fx.KEY64, _chacha_memory())
    assert verdict["status"] == "error" and "chacha_state_proof" in verdict["detail"]


def test_chacha_candidate_lengths_are_its_own_and_other_chains_keep_theirs():
    assert ds.build_oracle({"chain": CHACHA}, b"").candidate_lengths == (32, 64)
    assert ds.build_oracle({"chain": "aes"}, b"").candidate_lengths == (16, 24, 32, 176, 208, 240)
    assert ds.build_oracle({"chain": "hmac-sha256"}, b"").candidate_lengths == ds.HMAC_SHA256_LENGTHS
    assert set(ds.CHACHA_KEY_LENGTHS) <= set(ds.CANDIDATE_LENGTHS)
    with pytest.raises(ValueError):
        ds.build_oracle({"chain": CHACHA + ":x"}, b"")


def test_chacha_constants_equal_the_primitive():
    from memdiver.vol3plugins.linux.secrets import chacha_state_proof
    assert ds.CHACHA_CHAIN == chacha_state_proof.CHAIN
    assert ds.CHACHA_KEY_LENGTHS == chacha_state_proof.CANDIDATE_LENGTHS


_INLINED_CHACHA_SCRIPT = """\
import struct, sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("derived-state", {sources})
ch = fmt.chacha
key = bytes(range(64))
nonce = struct.pack(">Q", 3)
def ctx(half, counter):
    return (bytes(16) + half + struct.pack("<Q", counter) + nonce
            + ch.chacha20_block(half, counter, bytes(4) + nonce) + bytes(16))
data = bytes(4096) + ctx(key[:32], 1) + bytes(512) + ctx(key[32:], 0) + bytes(4096)

def find(needle):
    hits, pos = [], data.find(needle)
    while pos != -1:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits

def read(offset, length):
    return data[offset:offset + length]

oracle = fmt.build_oracle({{"chain": "chacha20-keystream"}}, b"")
good = oracle.verify(key, {{"find": find, "read": read}})
bad = oracle.verify(bytes([1]) + key[1:], {{"find": find, "read": read}})
print(good["status"], good["detail"], bad["status"], bad.get("undecided"))
"""


def test_chacha_inlined_bundle_proves_in_an_isolated_subprocess(tmp_path):
    bundle = render_bundle([inline_module(get_format(ds.KIND))])
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    script = tmp_path / "run.py"
    script.write_text(_INLINED_CHACHA_SCRIPT.format(sources=BUNDLE_SOURCES_NAME), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["proven", "derived-state:chacha20-keystream:openssl-prov",
                                     "error", "True"]


# -- one sweep per large pass (state_proof.NeedleSweep) -------------------------------------

LIMIT = 16


def _find_in_runs(runs, needle, limit=LIMIT):
    """The generated plugin's ``find_in_runs``: ``bytes.find`` per run, run order."""
    hits = []
    for start, data in runs:
        position = data.find(needle)
        while position != -1 and len(hits) < limit:
            hits.append(start + position)
            position = data.find(needle, position + 1)
        if len(hits) >= limit:
            break
    return hits


def _edge_runs():
    """Needles at run starts and ends, overlapping, after and inside zero runs, and one
    needle more often than the limit across runs."""
    edge, periodic = os.urandom(32), b"\xab\xcd" * 16
    zero_led, crowded = bytes(8) + os.urandom(24), os.urandom(32)
    seven = bytes(7) + b"\x01" + os.urandom(24)  # starts 7 bytes before a zero run ends
    first = edge + os.urandom(40) + periodic + b"\xab\xcd" * 4 + os.urandom(10) + edge
    zeros = bytes(4096) + edge + bytes(1000) + zero_led + bytes(3) + periodic[:31] + bytes(500) + seven
    crowd = (crowded + os.urandom(5)) * 10
    runs = [(0x1000, first), (0x9000, zeros), (0x20000, crowd), (0x30000, crowd[::-1]),
            (0x40000, crowd), (0x50000, edge[:-1]), (0x60000, b"")]
    return runs, [edge, periodic, zero_led, crowded, seven]


def test_sweep_finds_what_find_finds_at_edges_overlaps_zero_runs_and_the_limit():
    runs, needles = _edge_runs()
    sweep = ds._core().NeedleSweep(runs, needles + [os.urandom(32)], LIMIT)
    for needle in needles:
        assert sweep.find(needle) == _find_in_runs(runs, needle), needle.hex()
    edge, periodic, zero_led, crowded, _seven = needles
    assert sweep.find(edge) == [0x1000, 0x1000 + len(runs[0][1]) - 32, 0x9000 + 4096]
    assert len(sweep.find(periodic)) == 5, "overlapping hits all count"
    assert sweep.find(zero_led) == [0x9000 + 4096 + 32 + 1000], "a zero-led needle is found"
    assert len(sweep.find(crowded)) == LIMIT, "at most limit hits, the first in run order"


def test_sweep_without_zero_led_needles_skips_zero_runs_but_not_needles_beside_them():
    runs, needles = _edge_runs()
    edge, seven = needles[0], needles[-1]
    sweep = ds._core().NeedleSweep(runs, [edge, seven], LIMIT)
    assert sweep.find(edge) == _find_in_runs(runs, edge)
    assert sweep.find(seven) == _find_in_runs(runs, seven) and len(sweep.find(seven)) == 1


def test_sweep_matches_find_on_random_low_alphabet_memory():
    rng = __import__("random").Random(7)
    runs = [(i << 20, bytes(rng.choice(b"\x00\x00\x01\x02") for _ in range(3000)))
            for i in range(4)]
    needles = set()
    for _ in range(64):
        start, data = runs[rng.randrange(4)]
        at = rng.randrange(len(data) - 12)
        needles.add(data[at:at + rng.randrange(8, 12)])
    sweep = ds._core().NeedleSweep(runs, needles, 3)
    for needle in needles:
        assert sweep.find(needle) == _find_in_runs(runs, needle, 3)


def test_sweep_answers_none_for_needles_it_does_not_hold():
    sweep = ds._core().NeedleSweep([(0, b"abcdefgh" * 4)], [b"abcdefgh", b"abc"], LIMIT)
    assert sweep.find(b"abc") is None, "shorter than the prefix: the caller's find decides"
    assert sweep.find(b"bcdefgha") is None
    assert sweep.find(b"abcdefgh") == [0, 8, 16, 24]


def _pass(keys, data, readable_calls=None, find_calls=None):
    """A generated plugin's ctx for one pass over *data* (one run at 0x400000)."""
    runs = [(0x400000, data)]

    def find(needle):
        if find_calls is not None:
            find_calls.append(needle)
        return _find_in_runs(runs, needle)

    def readable():
        if readable_calls is not None:
            readable_calls.append(1)
        return runs
    return {"found": tuple(keys), "pending": tuple(keys), "find_limit": LIMIT,
            "find": find, "readable": readable}


def _large_pass_keys(count=200):
    return [KEY] + [os.urandom(32) for _ in range(count - 1)]


@pytest.mark.parametrize("chain, state", [
    ("aes", lambda: aes.expand_key(KEY)[32:32 + 32]),
    ("hmac-sha256", lambda: hkdf_midstate.pack_state(hkdf_midstate.hmac_sha256_midstates(KEY)[1]))])
def test_a_large_pass_sweeps_once_with_the_same_verdicts_as_find(chain, state, monkeypatch):
    keys = _large_pass_keys()
    data = _memory((STATE_SITE, state()))
    built = []
    real = ds._core().NeedleSweep
    monkeypatch.setattr(ds._core(), "NeedleSweep",
                        lambda *a: built.append(1) or real(*a))
    oracle, finds = ds.build_oracle({"chain": chain}, b""), []
    ctx = _pass(keys, data, find_calls=finds)
    swept = [oracle.verify(key, dict(ctx, offset=None)) for key in keys]
    assert built == [1] and finds == [], "one sweep for the whole pass, no find()"
    decoy = oracle.verify(_flip(KEY), dict(ctx, offset=None))
    assert finds and built == [1], "a key outside the pass falls back to find()"
    _assert_unverified(decoy)  # one bit off: never proven, never rejected
    plain = ds.build_oracle({"chain": chain}, b"")
    runs = ctx["readable"]()
    expected = [plain.verify(key, {"find": lambda n: _find_in_runs(runs, n), "offset": None})
                for key in keys]
    assert swept == expected
    assert swept[0]["status"] == "proven"
    assert all(v["status"] == "error" and v["undecided"] for v in swept[1:])


def test_needles_are_computed_once_per_key_of_the_pass(monkeypatch):
    keys = _large_pass_keys()
    oracle, computed = ds.build_oracle({"chain": "aes"}, b""), []
    real = oracle._needles
    monkeypatch.setattr(oracle, "_needles", lambda key: computed.append(key) or real(key))
    ctx = _pass(keys, _memory())
    for key in keys:
        oracle.verify(key, dict(ctx, offset=None))
    assert sorted(computed) == sorted(keys)


@pytest.mark.parametrize("drop", ["pending", "find_limit", "readable"])
def test_an_old_plugins_ctx_falls_back_to_find(drop):
    """A plugin rendered before ``pending``/``find_limit`` existed: find() per needle."""
    keys = _large_pass_keys()
    data = _memory((STATE_SITE, aes.expand_key(KEY)[32:64]))
    finds = []
    ctx = _pass(keys, data, find_calls=finds)
    del ctx[drop]
    verdict = ds.build_oracle({"chain": "aes"}, b"").verify(KEY, dict(ctx, offset=None))
    assert verdict["status"] == "proven" and finds


def test_a_ctx_without_a_pass_does_not_grow_the_last_pass_needle_cache():
    keys = _large_pass_keys(count=4)
    oracle = ds.build_oracle({"chain": "aes"}, b"")
    ctx = _pass(keys, _memory())
    oracle.verify(KEY, ctx)
    assert oracle._pass is not None
    for _ in range(3):
        oracle.verify(os.urandom(32), {"find": ctx["find"], "offset": None})
    assert oracle._pass is None, "a verify outside any pass caches nothing on the oracle"


def test_a_small_pass_uses_find():
    keys = _large_pass_keys(count=4)
    finds = []
    ctx = _pass(keys, _memory((STATE_SITE, aes.expand_key(KEY)[32:64])), find_calls=finds)
    assert ds.build_oracle({"chain": "aes"}, b"").verify(KEY, ctx)["status"] == "proven"
    assert len(finds) == 3, "below SWEEP_MIN_NEEDLES no sweep is built"
