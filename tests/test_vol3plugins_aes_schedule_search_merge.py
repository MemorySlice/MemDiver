"""H7/H8: the AES key-schedule search of ``linux.dmcrypt`` and ``memdiver.ssh`` now runs on
``linux/secrets/aes_scan`` (``confirmed_schedules``), and ``ssh_engine``'s pointer searches
got cheaper.  Each change must give the SAME results as the code it replaced: the replaced
implementations are frozen below as references and compared on synthetic memory that plants
every case the three searches treated differently (key sizes, word order, alignment, overlap,
full kernel contexts, buffer ends, low-entropy and repeated keys, the row limit).
"""
import random
import struct

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.linux import dmcrypt  # noqa: E402
from memdiver.vol3plugins.linux.secrets import aes, aes_scan, ssh_kdf  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_engine as E  # noqa: E402

RNG = random.Random(0xAE5)


def rand(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


# --------------------------------------------------------------------------- frozen references


def _ref_first_word_ok(buf, offset, key_len):
    box = aes.SBOX
    last = buf[offset + key_len - 4:offset + key_len]
    nxt = buf[offset + key_len:offset + key_len + 4]
    first = buf[offset:offset + 4]
    if len(nxt) < 4:
        return False
    return (first[0] ^ box[last[1]] ^ 1 == nxt[0] and first[1] ^ box[last[2]] == nxt[1]
            and first[2] ^ box[last[3]] == nxt[2] and first[3] ^ box[last[0]] == nxt[3])


def _ref_le_words(buf, byteorder):
    if byteorder == "little":
        return buf
    usable = len(buf) - len(buf) % 4
    return b"".join(buf[i:i + 4][::-1] for i in range(0, usable, 4))


def _ref_dmcrypt_schedule_at(buf, image, offset, byteorder):
    for key_len in (32, 24, 16):
        if not _ref_first_word_ok(image, offset, key_len):
            continue
        key = image[offset:offset + key_len]
        schedule = aes.expand_key(key)
        if image[offset:offset + len(schedule)] != schedule:
            continue
        return key, dmcrypt.o1_ctx_matches(buf[offset:offset + dmcrypt.AES_CTX_SIZE], key, byteorder)
    return None


def ref_dmcrypt_find(buf, base=0, byteorder="little", step=4):
    """``linux.dmcrypt.find_aes_schedules`` before the merge, as ``(address, key, full_ctx)``."""
    image = _ref_le_words(buf, byteorder)
    found = []
    offset = 0
    while offset + 176 <= len(image):
        hit = _ref_dmcrypt_schedule_at(buf, image, offset, byteorder)
        if hit is None:
            offset += step
            continue
        key, full_ctx = hit
        found.append((base + offset, key, full_ctx))
        offset += dmcrypt.AES_CTX_SIZE if full_ctx else len(aes.expand_key(key))
    return found


_REF_ZERO_PATTERNS = {
    4: E.re.compile(rb"(?s)(?=(?:\x00{12}(?!\x00{4}).{4}){9}\x00{12})"),
    6: E.re.compile(rb"(?s)(?=(?:(?!\x00{4}).{4}\x00{20}){7})"),
    8: E.re.compile(rb"(?s)(?=(?:(?!\x00{4}).{4}\x00{12}){6})"),
}


def _ref_relation(number, nk):
    if nk == 4:
        return (number >> 160) ^ (number >> 128) ^ (number >> 32)
    return (number >> (32 * nk)) ^ (number >> (32 * (nk - 1))) ^ number


def ref_ssh_find(memory, limit=256):
    """``ssh_engine.find_aes_schedules`` before the merge (whole segments, no windows)."""
    out, seen = [], set()
    for start, data in memory.segments:
        for nk in (4, 6, 8):
            key_len = 4 * nk
            zbytes = _ref_relation(int.from_bytes(data, "little"), nk).to_bytes(len(data), "little")
            for match in _REF_ZERO_PATTERNS[nk].finditer(zbytes):
                pos = match.start()
                if (start + pos) % 4:
                    continue
                for byteorder in ("little", "big"):
                    key = data[pos:pos + key_len]
                    if byteorder == "big":
                        key = ssh_kdf.swap_words(key)
                    if len(key) != key_len or key in seen or not E.high_entropy(key):
                        continue
                    schedule = aes.expand_key(key)
                    stored = schedule if byteorder == "little" else ssh_kdf.swap_words(schedule)
                    if data[pos:pos + len(stored)] == stored:
                        seen.add(key)
                        out.append((start + pos, key, byteorder))
                if len(out) >= limit:
                    return out
    return out


def ref_find_all(memory, needle, limit=64):
    hits = []
    for start, data in memory.segments:
        position = data.find(needle)
        while position >= 0 and len(hits) < limit:
            hits.append(start + position)
            position = data.find(needle, position + 1)
    return hits


# --------------------------------------------------------------------------- synthetic memory


def stored_schedule(key, byteorder):
    schedule = aes.expand_key(key)
    return schedule if byteorder == "little" else ssh_kdf.swap_words(schedule)


def planted_buffer(size, plants):
    buf = bytearray(rand(size))
    for at, blob in plants:
        buf[at:at + len(blob)] = blob
    return bytes(buf)


def dm_plants(byteorder):
    """Schedules a ctx scan must tell apart: every key size, a full kernel ctx (its 484 bytes
    are consumed), one schedule over another's tail, one unaligned, one that just fits."""
    k16, k24, k32, k_ctx, k_in = rand(16), rand(24), rand(32), rand(32), rand(16)
    ctx = aes.kernel_crypto_aes_ctx(k_ctx, byteorder)
    return [(8, stored_schedule(k16, byteorder)),
            (8 + 64, stored_schedule(k_in, byteorder)),          # over the first one's tail
            (400, stored_schedule(k24, byteorder)),
            (700, ctx),
            (1302, stored_schedule(k32, byteorder)),             # not 4-aligned
            (1600, stored_schedule(k32, byteorder)),
            (2048 - 180, stored_schedule(rand(16), byteorder))]  # 176 bytes fit, then 4 more


@pytest.mark.parametrize("byteorder", ["little", "big"])
@pytest.mark.parametrize("step", [4, 1, 2, 8, 12])
def test_dmcrypt_schedule_search_equals_the_replaced_walk(byteorder, step):
    for trial in range(6):
        size = 2048 + trial  # a trailing partial word on the big-endian image
        buf = planted_buffer(size, dm_plants(byteorder))
        ref = ref_dmcrypt_find(buf, 0x1000, byteorder, step)
        new = [(h.address, h.key, h.full_ctx) for h in dmcrypt.find_aes_schedules(buf, 0x1000, byteorder, step)]
        assert new == ref
        if step == 4:
            assert len(ref) >= 4 and any(full for _a, _k, full in ref)


def test_dmcrypt_schedule_at_equals_the_replaced_one():
    for byteorder in ("little", "big"):
        buf = planted_buffer(2048, dm_plants(byteorder))
        image = dmcrypt._le_words(buf, byteorder)
        assert image == _ref_le_words(buf, byteorder)
        for offset in range(0, len(image) + 8):
            hit = dmcrypt._schedule_at(buf, image, offset, byteorder)
            ref = _ref_dmcrypt_schedule_at(buf, image, offset, byteorder)
            assert (None if hit is None else (hit.key, hit.full_ctx)) == ref, offset


def test_first_word_ok_is_the_replaced_prefilter_and_the_bulk_one():
    buf = planted_buffer(1024, [(16, stored_schedule(rand(16), "little")),
                                (300, stored_schedule(rand(32), "little"))])
    bulk = set(aes_scan.candidate_offsets(buf, aes.SBOX, stride=1))
    for key_len in (16, 24, 32):
        for offset in range(len(buf) + 4):
            ok = aes_scan.first_word_ok(buf, aes.SBOX, offset, key_len)
            assert ok == _ref_first_word_ok(buf, offset, key_len), (offset, key_len)
            assert ok == ((offset, key_len) in bulk), (offset, key_len)


def test_confirmed_schedules_orders_by_offset_then_preference():
    k16, k32 = rand(16), rand(32)
    buf = planted_buffer(1024, [(400, stored_schedule(k32, "little")), (12, stored_schedule(k16, "little"))])
    assert aes_scan.confirmed_schedules(buf, aes) == [(12, k16), (400, k32)]
    assert aes_scan.confirmed_schedules(buf, aes, (16,)) == [(12, k16)]
    assert aes_scan.confirmed_schedules(buf, aes, stride=8) == [(400, k32)]
    assert aes_scan.schedule_key_at(buf, 12, 16, aes) == k16
    assert aes_scan.schedule_key_at(buf, 12, 24, aes) is None
    assert aes_scan.schedule_key_at(buf, 1020, 16, aes) is None


def test_swap_words_equals_the_replaced_join():
    for n in range(0, 13):
        data = rand(n)
        assert aes_scan.swap_words(data) == _ref_le_words(data, "big")


def _ssh_memory(seed_keys):
    """Segments at unaligned and aligned VAs with every key size in both word orders, a key
    repeated in a second segment, a low-entropy key and schedules that end their segment."""
    k = seed_keys
    seg_a = planted_buffer(0x3000, [(0x40, stored_schedule(k[0], "little")),
                                    (0x400, stored_schedule(k[1], "big")),
                                    (0x800, stored_schedule(k[2], "little")),
                                    (0x900, stored_schedule(k[3], "big")),
                                    (0xC00, stored_schedule(bytes(range(16)) * 2, "little")),  # 16 distinct: low
                                    (0xE00, stored_schedule(b"\x01\x02" * 8, "little")),       # low entropy
                                    (0x3000 - 176, stored_schedule(k[4], "big"))])
    seg_b = planted_buffer(0x1001, [(0x101, stored_schedule(k[0], "little")),   # repeat of k0
                                    (0x205, stored_schedule(k[5], "little")),
                                    (0x1001 - 240, stored_schedule(k[6], "little"))])  # ends the segment
    return E.Memory([(0x7F0000001000, seg_a), (0x7F0000010003, seg_b)])


def _keys():
    return [rand(16), rand(24), rand(32), rand(16), rand(16), rand(24), rand(32)]


@pytest.mark.parametrize("window", [1 << 30, 0x1000, 0x400])
def test_ssh_schedule_search_equals_the_replaced_one(monkeypatch, window):
    monkeypatch.setattr(E, "AES_WINDOW", window)
    for _trial in range(3):
        memory = _ssh_memory(_keys())
        ref = ref_ssh_find(memory)
        assert E.find_aes_schedules(memory) == ref
        assert len(ref) >= 7 and {order for _va, _k, order in ref} == {"little", "big"}
        for limit in (1, 2, 3, 5):
            assert E.find_aes_schedules(memory, limit=limit) == ref_ssh_find(memory, limit=limit)


def test_find_all_stops_at_the_limit_with_the_same_hits():
    needle = b"\xaa\xbb\xcc\xdd"
    segments = [(0x1000 * (i + 1) * 16, rand(64) + needle * 3 + rand(64)) for i in range(5)]
    memory = E.Memory(segments)
    for limit in (0, 1, 2, 3, 4, 7, 15, 16, 64):
        assert memory.find_all(needle, limit=limit) == ref_find_all(memory, needle, limit=limit)


def test_aligned_pointers_of_equals_one_search_per_va():
    target_a, target_b, target_c = 0x7F00DEADB000, 0x7F00CAFE0000, 0x7F0012345678
    blob = bytearray(rand(0x2000))
    struct.pack_into("<Q", blob, 0x100, target_a)                   # aligned
    struct.pack_into("<Q", blob, 0x203, target_b)                   # unaligned only
    for i in range(20):                                             # 20 unaligned, then aligned
        struct.pack_into("<Q", blob, 0x400 + 9 * i + 1, target_c)
    struct.pack_into("<Q", blob, 0x1000, target_c)
    memory = E.Memory([(0x10000, bytes(blob)), (0x20004, bytes(blob))])  # second one unaligned
    vas = [target_a, target_b, target_c, 0x1234, target_a]
    expected = {va: E._aligned_pointers(memory, va) for va in vas}
    assert E._aligned_pointers_of(memory, vas) == expected
    assert expected[target_a] and not expected[target_b]
    with pytest.raises(struct.error):  # a negative va is rejected as before
        E._aligned_pointers_of(memory, [-8])
