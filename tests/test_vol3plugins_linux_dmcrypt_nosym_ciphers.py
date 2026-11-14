"""``linux.dmcrypt --nosymbols`` for Serpent and Twofish volumes.

x86 v6.8 has no serpent/twofish XTS glue, so ``xts(serpent)`` is the generic ``crypto/xts.c``
template: the data and tweak keys sit in two SEPARATE tfm allocations with no fixed distance.
Synthetic physical memory (a vol3 ``BufferDataLayer``) holds ``serpent.kernel_ctx`` /
``twofish.kernel_ctx`` blobs at unrelated addresses, decoys (random bytes, a context with one
flipped bit, contexts of unrelated keys) and LUKS2 headers re-keyed from the cryptsetup
fixture; the only proof is the cipher-independent LUKS digest (O2).
"""

import base64
import hashlib
import json
import random

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import contexts  # noqa: E402
from volatility3.framework.layers import physical  # noqa: E402

from memdiver.vol3plugins.linux import dmcrypt, dmcrypt_nosym as nosym  # noqa: E402
from memdiver.vol3plugins.linux.secrets import aes, luks, serpent, twofish  # noqa: E402

from tests.test_vol3plugins_linux_dmcrypt import LUKS_FIXTURES  # noqa: E402

PAGE = dmcrypt.PAGE
RNG = random.Random(0x5E4F)
CIPHERS = {"serpent": serpent, "twofish": twofish}
FINDER_PAIRS = {"serpent": (nosym.np_serpent_offsets, nosym.int_serpent_offsets),
                "twofish": (nosym.np_twofish_offsets, nosym.std_twofish_offsets)}
HEADER_BYTES = 16384  # the primary LUKS2 header copy (binary header + JSON area)


def _rand(n: int) -> bytes:
    return RNG.randbytes(n)


def luks2_header(cipher: str, key: bytes, uuid: str, iterations: int = 1000) -> bytes:
    """The ``luks2-default`` fixture re-keyed: ``cipher``, ``len(key)`` and a PBKDF2 digest of
    ``key`` (cheap iterations), a new UUID and a valid header checksum."""
    head = bytearray((LUKS_FIXTURES / "luks2-default.hdr.bin").read_bytes()[:HEADER_BYTES])
    document = json.loads(bytes(head[4096:]).split(b"\0", 1)[0])
    salt = hashlib.sha256(uuid.encode()).digest()
    document["segments"]["0"]["encryption"] = cipher
    document["keyslots"]["0"]["key_size"] = document["keyslots"]["0"]["area"]["key_size"] = len(key)
    document["digests"]["0"].update(iterations=iterations, salt=base64.b64encode(salt).decode(),
                                    digest=base64.b64encode(hashlib.pbkdf2_hmac(
                                        "sha256", key, salt, iterations, 32)).decode())
    text = json.dumps(document, separators=(",", ":")).encode()
    head[4096:] = text + bytes(HEADER_BYTES - 4096 - len(text))
    head[168:208] = uuid.encode().ljust(40, b"\0")
    head[luks.LUKS2_CSUM_OFFSET:luks.LUKS2_CSUM_OFFSET + luks.LUKS2_CSUM_LENGTH] = bytes(luks.LUKS2_CSUM_LENGTH)
    head[luks.LUKS2_CSUM_OFFSET:luks.LUKS2_CSUM_OFFSET + 32] = hashlib.sha256(bytes(head)).digest()
    return bytes(head)


class Phys:
    """A physical address space in a bytearray of random high-entropy filler."""

    def __init__(self, size: int) -> None:
        self.buf = bytearray(_rand(size))

    def put(self, address: int, data: bytes) -> int:
        self.buf[address:address + len(data)] = data
        return address

    def layer(self):
        context = contexts.Context()
        layer = physical.BufferDataLayer(context, "cfg", "phys", bytes(self.buf))
        context.add_layer(layer)
        return context, layer


def _flipped(blob: bytes, byte: int = 100) -> bytes:
    return blob[:byte] + bytes([blob[byte] ^ 0x10]) + blob[byte + 1:]


def _scan(buf: bytes, finders=None, chunk: int = 0):
    scanner = nosym.ScheduleScanner(ctx_finders=finders if finders is not None else nosym.nosym_ctx_finders())
    scanner.chunk_size = chunk or len(buf)
    return list(scanner(buf, 0))


# --------------------------------------------------------------------------- the header helper


def test_rekeyed_luks2_header_verifies_its_own_key_only():
    key = _rand(64)
    header = luks.parse_luks2(luks2_header("serpent-xts-plain64", key, "11111111-2222-4333-8444-555555555555"))
    assert header.checksum_ok and luks.segment_crypto(header)[0]["cipher"] == "serpent-xts-plain64"
    assert luks.verify_volume_key(header, key).matched
    assert not luks.verify_volume_key(header, _rand(64)).matched


# --------------------------------------------------------------------------- prefilters


@pytest.mark.parametrize("name", sorted(CIPHERS))
@pytest.mark.parametrize("offset", [0x1000, 0x2004, 0x3008, 0x4ffc])
def test_numpy_and_stdlib_prefilters_agree_and_find_every_4_aligned_ctx(name, offset):
    module = CIPHERS[name]
    buf = bytearray(_rand(0x8000))
    buf[offset:offset + module.KERNEL_CTX_SIZE] = module.kernel_ctx(_rand(16))
    fast, slow = FINDER_PAIRS[name]
    found_fast, found_slow = fast(bytes(buf), len(buf)), slow(bytes(buf), len(buf))
    assert found_fast == found_slow and offset in found_fast


@pytest.mark.parametrize("name", sorted(CIPHERS))
@pytest.mark.parametrize("filler", [b"\0", b"\xff", b"\x5a\x5a\x5a\x5a\0\0\0\0"])
def test_constant_memory_proposes_no_ctx(name, filler):
    buf = filler * (0x10000 // len(filler))
    for finder in FINDER_PAIRS[name]:
        assert finder(buf, len(buf)) == []


def test_random_memory_proposes_no_serpent_ctx_and_the_limit_bounds_offsets():
    buf = _rand(0x40000)
    assert nosym.np_serpent_offsets(buf, len(buf)) == nosym.int_serpent_offsets(buf, len(buf)) == []
    planted = bytearray(buf)
    planted[0x100:0x100 + serpent.KERNEL_CTX_SIZE] = serpent.kernel_ctx(_rand(32))
    assert nosym.np_serpent_offsets(bytes(planted), 0x100) == []
    assert nosym.np_serpent_offsets(bytes(planted), 0x104) == [0x100]


# --------------------------------------------------------------------------- the scanner


@pytest.mark.parametrize("name, key_len", [("serpent", 16), ("serpent", 24), ("serpent", 32),
                                           ("twofish", 16), ("twofish", 24)])
def test_scanner_recovers_ctx_keys_of_every_size_and_ignores_decoys(name, key_len):
    module, key = CIPHERS[name], _rand(key_len)
    buf = bytearray(_rand(0x10000))
    buf[0x1008:0x1008 + module.KERNEL_CTX_SIZE] = module.kernel_ctx(key)
    decoy = _flipped(module.kernel_ctx(_rand(key_len)))
    buf[0x8000:0x8000 + len(decoy)] = decoy
    hits = _scan(bytes(buf))
    assert [(h.address, h.key, h.full_ctx, h.cipher) for h in hits] == [(0x1008, key, True, name)]


def test_ctx_scan_raises_the_overlap_only_when_needed():
    assert nosym.ScheduleScanner().overlap == nosym.NOSYM_OVERLAP
    assert nosym.ScheduleScanner(ctx_finders=nosym.nosym_ctx_finders()).overlap == twofish.KERNEL_CTX_SIZE
    serpent_only = [f for f in nosym.nosym_ctx_finders() if f.cipher == "serpent"]
    assert nosym.ScheduleScanner(ctx_finders=serpent_only).overlap == nosym.NOSYM_OVERLAP


def test_ctx_in_the_overlap_is_left_to_the_next_chunk_and_found_once_by_the_layer_scan():
    mem = Phys(0x20000)
    serpent_key, twofish_key = _rand(32), _rand(16)
    mem.put(0x3ff8, serpent.kernel_ctx(serpent_key))  # starts 8 bytes before a 16 KiB boundary
    mem.put(0x7ffc, twofish.kernel_ctx(twofish_key))
    assert _scan(bytes(mem.buf[:0x4000 + 0x2000]), chunk=0x3ff8) == []
    context, layer = mem.layer()
    scanner = nosym.ScheduleScanner(ctx_finders=nosym.nosym_ctx_finders())
    scanner.chunk_size = 0x4000
    hits = [h for h in layer.scan(context, scanner) if isinstance(h, nosym.aes_scan.ScheduleHit)]
    assert sorted((h.address, h.cipher, h.key) for h in hits) == [
        (0x3ff8, "serpent", serpent_key), (0x7ffc, "twofish", twofish_key)]


def test_big_endian_scanner_finds_a_word_swapped_serpent_ctx():
    key = _rand(32)
    buf = bytearray(_rand(0x4000))
    buf[0x800:0x800 + serpent.KERNEL_CTX_SIZE] = nosym.le_word_image(serpent.kernel_ctx(key), "big")
    scanner = nosym.ScheduleScanner("big", ctx_finders=nosym.nosym_ctx_finders())
    scanner.chunk_size = len(buf)
    assert [(h.address, h.key) for h in scanner(bytes(buf), 0)] == [(0x800, key)]


# --------------------------------------------------------------------------- binding + rows


UUIDS = ["5e4f0001-0000-4000-8000-%012x" % n for n in range(1, 6)]


def _scene():
    """Serpent-xts (2x32), Twofish-xts (2x16, tweak below data), Serpent-cbc-essiv (32), an
    AES LUKS2 header with no key in memory, unrelated serpent keys and decoys."""
    mem = Phys(0x80000)
    keys = {"serpent-xts": _rand(64), "twofish-xts": _rand(32), "serpent-essiv": _rand(32)}
    sk = keys["serpent-xts"]
    mem.put(0x2008, serpent.kernel_ctx(sk[:32]))  # ecb(serpent) child: data key
    mem.put(0x5a40, serpent.kernel_ctx(sk[32:]))  # crypto_cipher: tweak key, far away
    tk = keys["twofish-xts"]
    mem.put(0x9000, twofish.kernel_ctx(tk[16:]))  # tweak at the LOWER address
    mem.put(0xe010, twofish.kernel_ctx(tk[:16]))
    ek = keys["serpent-essiv"]
    mem.put(0x14000, serpent.kernel_ctx(ek))
    mem.put(0x15800, serpent.kernel_ctx(hashlib.sha256(ek).digest()))  # the ESSIV salt cipher
    stray = _rand(32)
    mem.put(0x16400, serpent.kernel_ctx(stray))  # an unrelated serpent key: a decoy half
    mem.put(0x17000, _flipped(serpent.kernel_ctx(_rand(32))))
    mem.put(0x18000, _flipped(twofish.kernel_ctx(_rand(16)), 2000))
    mem.put(0x1c000, aes.kernel_crypto_aes_ctx(_rand(32)))  # a lone AES schedule
    headers = [("serpent-xts-plain64", sk), ("twofish-xts-plain64", tk), ("serpent-cbc-essiv:sha256", ek),
               ("aes-xts-plain64", _rand(64))]
    for number, (cipher, key) in enumerate(headers):
        mem.put(0x20000 + number * 0x8000, luks2_header(cipher, key, UUIDS[number]))
    return mem, keys, stray


def test_serpent_and_twofish_volumes_are_proven_by_the_luks_digest():
    mem, keys, stray = _scene()
    context, layer = mem.layer()
    records, summary = nosym.collect(context, layer)
    by_cipher = {r.cipher: r for r in records if r.uuid}
    for cipher, name in (("serpent-xts-plain64", "serpent-xts"), ("twofish-xts-plain64", "twofish-xts"),
                         ("serpent-cbc-essiv:sha256", "serpent-essiv")):
        row = by_cipher[cipher]
        assert (row.verdict.status, row.verdict.oracle, row.verdict.key) == (
            dmcrypt.PROVEN, "O1+O2:luks-digest", keys[name]), cipher
        assert row.verdict.o2[0] == "pass"
    assert "separate-tfms" in by_cipher["serpent-xts-plain64"].detail
    assert "serpent contexts" in by_cipher["serpent-xts-plain64"].detail
    assert "swapped" in by_cipher["twofish-xts-plain64"].detail  # tweak ctx sat at the lower address
    assert by_cipher["aes-xts-plain64"].verdict.status == dmcrypt.NONE
    leftovers = [r for r in records if not r.uuid]
    assert [(r.name, r.cipher, r.verdict.status, r.verdict.key) for r in leftovers] == [
        ("nosym-serpent-single-1", "serpent", dmcrypt.UNVERIFIED, stray)]
    assert (summary["serpent"], summary["twofish"], summary["schedules"], summary["luks"]) == (5, 2, 1, 4)
    assert "5 serpent + 2 twofish contexts" in nosym.summary_text(summary)


def test_pbkdf2_runs_are_bounded_and_counted():
    mem, _keys, _stray = _scene()
    context, layer = mem.layer()
    _records, summary = nosym.collect(context, layer)
    # serpent-xts: 3 32-byte keys not in an essiv pair -> <= 3 pairs x 2 orders; twofish: 1 pair
    # (<= 2 orders); essiv: 1 paired candidate; aes: no 64-byte candidate.
    assert 3 <= summary["pbkdf2"] <= 6 + 2 + 1


def test_pair_cap_reports_untried_pairs():
    index = dmcrypt.LuksIndex()
    key = _rand(32)
    blob = luks2_header("serpent-xts-plain64", key, UUIDS[0])
    index.admit(0x1000, luks.parse_luks2(blob))
    target = nosym.luks_targets(index)[0]
    assert (target.kind, target.block_cipher, target.key_bytes) == ("xts", "serpent", 32)
    placed = [(0x1000 * n, _rand(16)) for n in range(1, 9)] + [(0x100000, key[:16]), (0x100010, key[16:])]
    singles = [nosym.aes_scan.Candidate("single", k, "single", (address,), True, True, cipher="serpent")
               for address, k in placed]
    assert nosym.separate_tfm_pairs(target, singles)[0].addresses == (0x100000, 0x100010)  # nearest first
    binding = nosym.bind_luks(index, target, [], singles[:8], max_tries=10)
    assert binding.candidate is None and binding.tries == 10 and binding.untried == 28 * 2 - 10
    binding = nosym.bind_luks(index, target, [], singles, max_tries=1)
    assert (binding.key, binding.tries) == (key, 1)


def test_aes_candidates_never_fit_a_serpent_header_and_vice_versa():
    index = dmcrypt.LuksIndex()
    key = _rand(32)
    index.admit(0x1000, luks.parse_luks2(luks2_header("serpent-cbc-essiv:sha256", key, UUIDS[1])))
    target = nosym.luks_targets(index)[0]
    as_aes = nosym.aes_scan.Candidate("single", key, "single", (0x10,), True, True)
    binding = nosym.bind_luks(index, target, [], [as_aes])
    assert binding.tries == 0 and binding.candidate is None
    as_serpent = nosym.aes_scan.Candidate("single", key, "single", (0x10,), True, True, cipher="serpent")
    assert nosym.bind_luks(index, target, [], [as_serpent]).key == key


def test_unsupported_cipher_header_is_not_tested():
    index = dmcrypt.LuksIndex()
    index.admit(0x1000, luks.parse_luks2(luks2_header("camellia-xts-plain64", _rand(64), UUIDS[2])))
    target = nosym.luks_targets(index)[0]
    binding = nosym.bind_luks(index, target, [], [])
    assert target.kind == "" and binding.tries == 0 and "Serpent/Twofish" in binding.o2[1]
