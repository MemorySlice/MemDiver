"""``keyscan``: the shared stdlib key scan (AES schedules, ChaCha20 contexts) over memory runs.

States are synthesized in their real layouts inside random memory. ChaCha20 blocks come
from an INDEPENDENT implementation (``cryptography``; its 16-byte nonce is state words
12..15, i.e. counter LE64 || nonce), AES schedules from the repo's ``aes.expand_key``
(checked against FIPS-197 in its own tests) -- the scan's prefilter and S-box are its own.

``keyscan`` is loaded from its file alone, the way a synthesized plugin executes an inlined
primitive: no package context, the primitives passed in.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import random
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes, chacha
from memdiver.vol3plugins.linux.secrets import chacha_state_proof as csp
from tests.test_vol3plugins_import_rules import import_violations, py38_violations

algorithms = pytest.importorskip("cryptography.hazmat.primitives.ciphers.algorithms")
from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: E402

KEYSCAN_PATH = Path(__file__).resolve().parent.parent / "vol3plugins/linux/secrets/keyscan.py"
_spec = importlib.util.spec_from_file_location("keyscan_under_test", KEYSCAN_PATH)
ks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ks)

BASE = 0x7F3A_0000_0000
SIZE = 1 << 16
NONCE8 = struct.pack(">Q", 15)  # OpenSSH: the sequence number, big-endian


def key_of(label: str, length: int = 32) -> bytes:
    return hashlib.sha512(label.encode()).digest()[:length]


def flip(blob: bytes, index: int = 0) -> bytes:
    return blob[:index] + bytes([blob[index] ^ 1]) + blob[index + 1:]


def memory(*placed, size: int = SIZE, seed: int = 1) -> bytes:
    data = bytearray(random.Random(seed).randbytes(size))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def run(segments, **kwargs):
    return ks.scan(segments, aes=aes, chacha=chacha, chacha_proof=csp, **kwargs)


def rows(hits):
    return [(h["algorithm"], h["layout"], h["proof"], h["va"]) for h in hits]


def swapped(blob: bytes) -> bytes:
    return b"".join(blob[i:i + 4][::-1] for i in range(0, len(blob), 4))


def schedule(key: bytes, encoding: str = "natural") -> bytes:
    stored = aes.expand_key(key)
    return stored if encoding == "natural" else swapped(stored)


def ref_block(key: bytes, counter: int, nonce8: bytes = NONCE8) -> bytes:
    nonce16 = struct.pack("<Q", counter) + nonce8
    return Cipher(algorithms.ChaCha20(key, nonce16), mode=None).encryptor().update(bytes(64))


def openssl_ctx(key: bytes, counter: int, buf: bytes, partial: int = 8) -> bytes:
    """``PROV_CIPHER_CTX tail (16) | key | counter[4] | buf[64] | partial_len``; key at +16."""
    return (bytes(range(1, 17)) + key + struct.pack("<Q", counter) + NONCE8 + buf
            + struct.pack("<I", partial) + bytes(12))


def libtomcrypt_ctx(key: bytes, counter: int, ksleft: int, tail_from: bytes = None) -> bytes:
    """``input[16] | kstream[64] | ksleft | ivlen | rounds``; kstream's head is stale."""
    block = ref_block(tail_from or key, counter - 1)
    kstream = key_of("stale", 64)[:64 - ksleft] + block[64 - ksleft:]
    return (csp.SIGMA + key + struct.pack("<Q", counter) + NONCE8 + kstream
            + struct.pack("<QQi", ksleft, 8, 20) + bytes(4))


def chacha_ctx(key: bytes) -> bytes:
    """OpenSSH's own ``chacha_ctx``: ``u_int input[16]``, no cached block."""
    return csp.SIGMA + key + struct.pack("<Q", 1) + NONCE8


# --------------------------------------------------------------------------- AES


@pytest.mark.parametrize("encoding", ["natural", "swapped"])
@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_aes_schedule_is_proven(key_len, encoding):
    key = key_of("aes-%d-%s" % (key_len, encoding), key_len)
    hits, stats = run([(BASE, memory((0x2004, schedule(key, encoding))))])
    assert rows(hits) == [("aes", "aes-schedule", "proven", BASE + 0x2004)]
    hit = hits[0]
    assert (hit["key"], hit["bits"], hit["encoding"]) == (key, 8 * key_len, encoding)
    assert hit["proof_class"] == "D" and hit["copies"] == [] and not hit["test_vector"]
    assert hit["detail"] == "live key, role unknown (aes-schedule %s)" % encoding
    assert stats["keys"] == {"proven": 1, "unverified": 0, "test_vectors": 0}
    assert stats["complete"] and stats["bytes_scanned"] == stats["bytes_total"] == SIZE


@pytest.mark.parametrize("where", [0, 100, 175])
def test_aes_schedule_one_bit_off_is_not_reported(where):
    stored = bytearray(schedule(key_of("decoy", 16)))
    stored[where] ^= 0x10
    assert run([(BASE, memory((0x2000, bytes(stored))))])[0] == []


def test_aes_schedule_must_be_word_aligned():
    assert run([(BASE, memory((0x2001, schedule(key_of("odd")))))])[0] == []


def test_low_entropy_key_schedule_is_not_a_key():
    """An unkeyed context expands the zero key: a valid schedule, but no secret."""
    hits, stats = run([(BASE, memory((0x2000, schedule(bytes(16)))))])
    assert hits == [] and stats["families"]["aes"]["candidates"] == 1


def test_sbox_is_the_aes_sbox():
    assert ks._KS_SBOX[0x00] == 0x63 and ks._KS_SBOX[0x53] == 0xED and ks._KS_SBOX[0xFF] == 0x16
    assert ks._KS_SBOX == bytes(aes._AES_SBOX)


def test_test_vector_keys_are_labelled_not_live():
    sp800 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    hits, stats = run([(BASE, memory((0x1000, schedule(bytes(range(32)))),
                                     (0x3000, schedule(sp800, "swapped"))))])
    assert [(h["test_vector"], h["key"]) for h in hits] == [(True, bytes(range(32))), (True, sp800)]
    assert all(h["detail"].startswith("test-vector key, not a live key") for h in hits)
    assert stats["keys"] == {"proven": 0, "unverified": 0, "test_vectors": 2}
    assert ks.is_test_vector(bytes(range(7, 23))) and not ks.is_test_vector(key_of("x"))


# --------------------------------------------------------------------------- ChaCha20


@pytest.mark.parametrize("key_mod16", [0, 8])
@pytest.mark.parametrize("cached", ["counter", "counter-1", "poly1305-key"])
def test_openssl_prov_context_is_proven(cached, key_mod16):
    key, counter = key_of("prov-%s" % cached), 7
    buf = ref_block(key, {"counter": counter, "counter-1": counter - 1, "poly1305-key": 0}[cached])
    hits, _ = run([(BASE, memory((0x3000 + key_mod16, openssl_ctx(key, counter, buf))))])
    assert rows(hits) == [("chacha20", "openssl-prov", "proven", BASE + 0x3010 + key_mod16)]
    assert hits[0]["key"] == key and hits[0]["detail"] == "live key, role unknown (openssl-prov)"


def test_openssl_prov_context_one_bit_off_is_not_reported():
    key = key_of("prov-decoy")
    ctx = openssl_ctx(key, 7, ref_block(flip(key, 31), 7))
    hits, stats = run([(BASE, memory((0x3000, ctx)))])
    assert hits == [] and stats["families"]["chacha-openssl-prov"]["checked"] == 1


def test_libtomcrypt_state_is_proven_by_its_tail():
    key = key_of("tomcrypt")
    hits, _ = run([(BASE, memory((0x4000, libtomcrypt_ctx(key, 9, ksleft=40))))])
    assert rows(hits) == [("chacha20", "libtomcrypt", "proven", BASE + 0x4010)]


@pytest.mark.parametrize("tail", ["consumed", "one-bit-off"])
def test_libtomcrypt_state_without_a_matching_block_is_unverified(tail):
    key = key_of("tomcrypt-" + tail)
    ctx = (libtomcrypt_ctx(key, 9, ksleft=0) if tail == "consumed"
           else libtomcrypt_ctx(key, 9, ksleft=40, tail_from=flip(key, 5)))
    hits, _ = run([(BASE, memory((0x4000, ctx)))])
    assert rows(hits) == [("chacha20", "libtomcrypt", "unverified", BASE + 0x4010)]
    assert hits[0]["detail"].startswith("candidate key, role unknown (libtomcrypt structure")


def test_openssh_chacha_ctx_pair_is_unverified():
    k2, k1 = key_of("main K2"), key_of("header K1")
    hits, stats = run([(BASE, memory((0x5000, chacha_ctx(k2) + chacha_ctx(k1))))])
    assert rows(hits) == [("chacha20", "openssh-chacha_ctx", "unverified", BASE + 0x5010),
                          ("chacha20", "openssh-chacha_ctx", "unverified", BASE + 0x5050)]
    assert [h["key"] for h in hits] == [k2, k1]
    assert stats["keys"] == {"proven": 0, "unverified": 2, "test_vectors": 0}


def test_lone_constant_before_random_bytes_is_noise():
    hits, stats = run([(BASE, memory((0x5000, csp.SIGMA)))])
    assert hits == [] and stats["families"]["chacha-sigma"]["checked"] == 1


def test_random_memory_has_no_key():
    hits, stats = run([(BASE, memory(size=2 << 20, seed=7))])
    assert hits == [] and stats["keys"]["proven"] == 0 and stats["complete"]


# --------------------------------------------------------------------------- rows, runs, deadline


def test_one_row_per_key_with_copies():
    key, chacha_key = key_of("copied"), key_of("chacha copied")
    data = memory((0x6000, schedule(key)), (0x1000, schedule(key, "swapped")),
                  (0x9000, schedule(key)), (0xB000, chacha_ctx(chacha_key) + chacha_ctx(key_of("o"))),
                  (0xD000, openssl_ctx(chacha_key, 3, ref_block(chacha_key, 3))))
    hits, _ = run([(BASE, data)])
    aes_row = [h for h in hits if h["algorithm"] == "aes"]
    assert [(h["va"], h["copies"]) for h in aes_row] == [(BASE + 0x1000, [BASE + 0x6000, BASE + 0x9000])]
    proven = [h for h in hits if h["key"] == chacha_key]
    assert [(h["proof"], h["va"], h["copies"]) for h in proven] == [
        ("proven", BASE + 0xD010, [BASE + 0xB010])]


def test_contiguous_runs_are_merged_and_gaps_are_not():
    key = key_of("straddle")
    data = memory((0x2000 - 100, schedule(key)))
    halves = [(BASE + 0x2000, data[0x2000:]), (BASE, data[:0x2000])]
    hits, stats = run(halves)
    assert rows(hits) == [("aes", "aes-schedule", "proven", BASE + 0x2000 - 100)]
    assert stats["runs"] == 1
    gapped = [(BASE, data[:0x2000]), (BASE + 0x3000, data[0x2000:])]
    assert run(gapped)[0] == [] and ks.merge_runs(gapped) == gapped


def test_states_straddling_scan_windows_are_found_once():
    key = key_of("windows")
    data = memory((0x1000 - 96, schedule(key)), (0x2000 - 40, openssl_ctx(key, 2, ref_block(key, 2))),
                  (0x3000 - 32, libtomcrypt_ctx(key_of("w2"), 4, ksleft=64)),
                  (0x4004, schedule(key_of("w3", 16))))      # just after a window start
    small, small_stats = run([(BASE, data)], window=0x1000)
    whole, whole_stats = run([(BASE, data)])
    assert small == whole and len(whole) == 4
    assert small_stats["families"] == whole_stats["families"]  # no candidate seen twice


def test_deadline_in_the_past_stops_before_scanning():
    hits, stats = run([(BASE, memory((0x2000, schedule(key_of("late")))))],
                      deadline=time.monotonic() - 1)
    assert hits == [] and stats["bytes_scanned"] == 0
    assert (stats["complete"], stats["stopped"]) == (False, "deadline")


def test_deadline_stops_mid_scan_and_counts_whole_windows():
    early, late = key_of("early"), key_of("late")
    data = memory((0x0100, schedule(early)), (0x3100, schedule(late)))
    ticks = iter(range(1000))
    hits, stats = run([(BASE, data)], window=0x1000, deadline=6, clock=lambda: next(ticks))
    assert [h["key"] for h in hits] == [early]          # 3 steps per window: 2 windows done
    assert (stats["bytes_scanned"], stats["stopped"]) == (0x2000, "deadline")


def test_missing_primitives_skip_their_families():
    data = [(BASE, memory((0x2000, schedule(key_of("only aes")))))]
    hits, stats = ks.scan(data, aes=aes)
    assert rows(hits) == [("aes", "aes-schedule", "proven", BASE + 0x2000)]
    assert stats["skipped"] == ["chacha-sigma", "chacha-openssl-prov"]
    assert ks.scan(data)[1]["skipped"] == list(ks.FAMILIES)


# --------------------------------------------------------------------------- paste-safe rules


SOURCE = KEYSCAN_PATH.read_text(encoding="utf-8")


def test_python38_syntax_and_stdlib_only_imports():
    tree = ast.parse(SOURCE, feature_version=(3, 8))
    assert py38_violations(SOURCE) == [] and import_violations(SOURCE) == []
    siblings = {p.stem for p in Path(aes.__file__).parent.glob("*.py")} | {"memdiver", "vol3plugins"}
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Name) and node.id == "__file__")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            assert getattr(node, "level", 0) == 0
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
            for name in names:
                top = name.split(".")[0]
                assert top in sys.stdlib_module_names and top != "__future__", name
                assert top not in siblings, name


STANDALONE = r"""
import importlib.util, struct, sys
for blocked in ("cryptography", "memdiver", "volatility3"):
    sys.modules[blocked] = None
def load(name):
    spec = importlib.util.spec_from_file_location(name, sys.argv[1] + "/" + name + ".py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
aes, chacha, proof, ks = (load(n) for n in ("aes", "chacha", "chacha_state_proof", "keyscan"))
key = bytes(range(40, 72))
ctx = bytes(16) + key + struct.pack("<Q", 3) + bytes(8) + chacha.chacha20_block(key, 3, bytes(12))
data = bytearray(256) + aes.expand_key(bytes(range(9, 41))) + bytes(64) + ctx + bytes(4) + bytes(256)
data[688:692] = b"\x08\0\0\0"
hits, _ = ks.scan([(0x1000, bytes(data))], aes=aes, chacha=chacha, chacha_proof=proof)
print(" ".join(h["layout"] for h in hits))
"""


def test_runs_pasted_alone_without_cryptography_or_memdiver(tmp_path):
    for path in (KEYSCAN_PATH, *(Path(m.__file__) for m in (aes, chacha, csp))):
        shutil.copy(path, tmp_path / path.name)
    proc = subprocess.run([sys.executable, "-I", "-c", STANDALONE, str(tmp_path)],
                          capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.split() == ["aes-schedule", "openssl-prov"]
