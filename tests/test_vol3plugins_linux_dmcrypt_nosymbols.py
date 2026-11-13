"""``linux.dmcrypt --nosymbols``: dm-crypt keys from the physical layer alone.

Synthetic physical memory (a vol3 ``BufferDataLayer``) holds kernel ``crypto_aes_ctx`` key
schedules laid out the way the x86 AES-NI / arm64 CE XTS drivers and the ESSIV template keep
them, decoy schedules, random high-entropy pages and real cryptsetup LUKS1 headers
(``tests/fixtures/luks``).  Covered: the stdlib prefilter (and its agreement with MemDiver's
numpy finder), the chunked scanner, XTS/ESSIV pairing, O2 binding to resident LUKS headers,
the "never proven without O2" rule, the output rows/exports, and the requirement waiver that
lets ``--nosymbols`` run without any kernel symbol table.
"""

import hashlib
import io
import json
import os
import random
import struct

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import contexts, interfaces  # noqa: E402
from volatility3.framework.layers import physical  # noqa: E402

from memdiver.vol3plugins.linux import dmcrypt, dmcrypt_nosym as nosym  # noqa: E402
from memdiver.vol3plugins.linux.secrets import aes, aes_scan, luks  # noqa: E402

from tests.test_vol3plugins_linux_dmcrypt import LUKS_FIXTURES, _gt  # noqa: E402

PAGE = dmcrypt.PAGE
RNG = random.Random(0x5EED)


def _rand(n: int) -> bytes:
    return bytes(RNG.getrandbits(8) for _ in range(n))


def _ctx(key: bytes) -> bytes:
    return aes.kernel_crypto_aes_ctx(key)


class Phys:
    """A physical address space in a bytearray (random high-entropy filler by default)."""

    def __init__(self, size: int = 64 * PAGE, fill: bytes = b"") -> None:
        self.buf = bytearray(fill or _rand(size))

    def put(self, address: int, data: bytes) -> int:
        self.buf[address:address + len(data)] = data
        return address

    def layer(self, context=None):
        context = context or contexts.Context()
        layer = physical.BufferDataLayer(context, "cfg", "phys", bytes(self.buf))
        context.add_layer(layer)
        return context, layer


def _hits(buf: bytes, finder=None, chunk: int = 0):
    scanner = nosym.ScheduleScanner(finder=finder)
    scanner.chunk_size = chunk or len(buf)
    return list(scanner(buf, 0))


# --------------------------------------------------------------------------- prefilter


@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_prefilter_finds_kernel_schedules_of_every_key_size(key_len):
    key = _rand(key_len)
    mem = Phys(16 * PAGE)
    mem.put(0x2004, _ctx(key))
    offsets = aes_scan.candidate_offsets(bytes(mem.buf), aes.SBOX)
    assert (0x2004, key_len) in offsets
    hits = _hits(bytes(mem.buf))
    assert [(h.address, h.key, h.full_ctx) for h in hits] == [(0x2004, key, True)]


def test_prefilter_honours_the_stride():
    key = _rand(32)
    mem = Phys(8 * PAGE)
    mem.put(0x1002, _ctx(key))  # not 4-byte aligned: never a kernel crypto_aes_ctx
    buf = bytes(mem.buf)
    assert all(o != 0x1002 for o, _l in aes_scan.candidate_offsets(buf, aes.SBOX, stride=4))
    assert (0x1002, 32) in aes_scan.candidate_offsets(buf, aes.SBOX, stride=1)


def test_random_and_constant_memory_yield_no_schedule():
    assert _hits(os.urandom(1 << 20)) == []
    for byte in (0x00, 0x09, 0x52, 0xFF):  # 0x09 -> S-box 0x01, 0x52 -> 0x00
        assert aes_scan.candidate_offsets(bytes([byte]) * 65536, aes.SBOX) == []


def test_a_schedule_with_one_wrong_word_is_not_confirmed():
    key = _rand(32)
    ctx = bytearray(_ctx(key))
    ctx[100] ^= 1  # a derived word deep in key_enc
    mem = Phys(8 * PAGE)
    mem.put(0x1000, bytes(ctx))
    assert _hits(bytes(mem.buf)) == []


def test_key_enc_only_schedule_is_found_without_full_ctx_o1():
    key = _rand(16)
    mem = Phys(8 * PAGE)
    mem.put(0x1000, aes.expand_key(key))  # userspace-style: no key_dec / key_length after it
    hits = _hits(bytes(mem.buf))
    assert [(h.key, h.full_ctx) for h in hits] == [(key, False)]


def test_numpy_and_stdlib_finders_agree():
    finder = nosym.numpy_schedule_finder()
    if finder is None:
        pytest.skip("MemDiver's numpy finder is not importable")
    mem = Phys(64 * PAGE)
    for index, key_len in enumerate([16, 24, 32, 32, 16, 24]):
        mem.put(0x1000 + index * 0x2400 + 4 * index, _ctx(_rand(key_len)))
    mem.put(0x30000, aes.expand_key(_rand(32)))
    buf = bytes(mem.buf)
    assert _hits(buf, finder) == _hits(buf)
    assert len(_hits(buf)) == 7


def test_numpy_finder_is_disabled_by_the_purepy_switch(monkeypatch):
    monkeypatch.setenv("MEMDIVER_PUREPY_CRYPTO", "1")
    assert nosym.numpy_schedule_finder() is None


def test_scanner_leaves_hits_in_the_overlap_to_the_next_chunk():
    mem = Phys(4 * PAGE)
    mem.put(0x2000, _ctx(_rand(32)))
    assert _hits(bytes(mem.buf), chunk=0x2000) == []
    assert len(_hits(bytes(mem.buf), chunk=0x2004)) == 1


def test_layer_scan_finds_each_schedule_once_across_chunk_boundaries():
    mem = Phys(64 * PAGE)
    keys = [_rand(32) for _ in range(3)]
    for index, key in enumerate(keys):
        mem.put(0x10000 * (index + 1) - 200, _ctx(key))  # straddles a 64 KiB chunk boundary
    context, layer = mem.layer()
    scanner = nosym.ScheduleScanner()
    scanner.chunk_size = 0x10000
    found = list(layer.scan(context, scanner))
    assert sorted(h.key for h in found) == sorted(keys)


def test_big_endian_word_image_matches_the_walks_le_words():
    data = _rand(4099)
    assert nosym.le_word_image(data, "little") is data
    assert nosym.le_word_image(data, "big") == dmcrypt._le_words(data, "big")


def test_big_endian_scanner_finds_a_word_swapped_schedule():
    key = _rand(32)
    mem = Phys(8 * PAGE)
    mem.put(0x1000, aes.kernel_crypto_aes_ctx(key, "big"))
    scanner = nosym.ScheduleScanner("big")
    scanner.chunk_size = len(mem.buf)
    assert [(h.address, h.key, h.full_ctx) for h in scanner(bytes(mem.buf), 0)] == [(0x1000, key, True)]


def test_find_needles_is_non_overlapping_ordered_and_bounded():
    data = b"..LUKS\xba\xbe..SKUL\xba\xbe" + b'{"keyslots":{"keyslots":{' + b"LUKS\xba\xbe"
    found = nosym.find_needles(data, dmcrypt.LUKS_SCAN_NEEDLES, len(data))
    assert found == [(2, luks.LUKS_MAGIC), (10, luks.LUKS2_SECONDARY_MAGIC),
                     (16, dmcrypt.LUKS2_JSON_START), (41, luks.LUKS_MAGIC)]
    assert nosym.find_needles(data, dmcrypt.LUKS_SCAN_NEEDLES, 16) == found[:2]


def test_needles_and_schedules_come_from_one_scanner_pass_with_the_overlap_rule():
    key = _rand(32)
    mem = Phys(4 * PAGE)
    mem.put(0x100, _ctx(key))
    mem.put(0x2000, luks.LUKS_MAGIC)
    scanner = nosym.ScheduleScanner(needles=dmcrypt.LUKS_SCAN_NEEDLES)
    scanner.chunk_size = 0x2000  # the magic sits in the overlap: the next chunk reports it
    hits = list(scanner(bytes(mem.buf), 0))
    assert [type(h).__name__ for h in hits] == ["ScheduleHit"]
    scanner.chunk_size = 0x2001
    assert nosym.NeedleHit(0x2000, luks.LUKS_MAGIC) in list(scanner(bytes(mem.buf), 0))


def test_schedule_cap_stops_collecting_schedules_but_not_the_luks_scan(monkeypatch):
    mem, _xts, _essiv, _vera = _scene()
    context, layer = mem.layer()
    monkeypatch.setattr(nosym, "NOSYM_MAX_SCHEDULES", 2)
    scan = nosym.scan_physical(context, layer)
    assert len(scan.schedules) == 2
    assert [a for a, _n in scan.luks_hits] == [0x10000, 0x20000]


# --------------------------------------------------------------------------- pairing


def _schedule_hits(*placed):
    return [aes_scan.ScheduleHit(address, key, True) for address, key in placed]


def test_xts_layouts_come_from_the_driver_table():
    layouts = {(lay.distance, lay.first_role): lay for lay in nosym.nosym_xts_layouts()}
    assert layouts[(496, "tweak")].name == "__xts-aes-aesni" and layouts[(496, "tweak")].order_known
    assert layouts[(488, "data")].name.startswith("xts-aes-") and layouts[(488, "data")].order_known
    assert not layouts[(484, "data")].order_known


def test_aesni_xts_pair_is_data_then_tweak():
    data, tweak = _rand(32), _rand(32)
    paired, singles = aes_scan.build_candidates(
        _schedule_hits((0x1000, tweak), (0x1000 + 496, data)), nosym.nosym_xts_layouts())
    assert [(c.kind, c.key, c.layout, c.order_known) for c in paired] == [
        ("xts", data + tweak, "__xts-aes-aesni", True)]
    assert singles == []


def test_arm64_ce_xts_pair_and_adjacent_pair_with_unknown_order():
    a, b, c, d = (_rand(16) for _ in range(4))
    paired, _ = aes_scan.build_candidates(
        _schedule_hits((0x1000, a), (0x1000 + 488, b), (0x4000, c), (0x4000 + 484, d)),
        nosym.nosym_xts_layouts())
    by_key = {cand.key: cand for cand in paired}
    assert by_key[a + b].order_known
    assert not by_key[c + d].order_known
    assert aes_scan.key_variants(by_key[c + d]) == [c + d, d + c]


def test_decoys_do_not_pair():
    paired, singles = aes_scan.build_candidates(
        _schedule_hits((0x1000, _rand(32)), (0x1000 + 512, _rand(32)),  # wrong distance
                       (0x4000, _rand(16)), (0x4000 + 496, _rand(32))),  # different key sizes
        nosym.nosym_xts_layouts())
    assert paired == [] and len(singles) == 4


def test_essiv_pair_is_data_key_plus_its_sha256():
    data = _rand(32)
    decoy = _rand(32)
    paired, singles = aes_scan.build_candidates(
        _schedule_hits((0x1000, data), (0x9000, hashlib.sha256(data).digest()), (0x5000, decoy)),
        nosym.nosym_xts_layouts())
    assert [(c.kind, c.key, c.layout) for c in paired] == [("essiv", data, "essiv:sha256")]
    assert [s.key for s in singles] == [decoy]


def test_copies_of_one_key_count_once():
    data, tweak = _rand(32), _rand(32)
    hits = _schedule_hits((0x1000, tweak), (0x1000 + 496, data), (0x8000, tweak), (0x8000 + 496, data),
                          (0xA000, data), (0xC000, data))
    paired, singles = aes_scan.build_candidates(hits, nosym.nosym_xts_layouts())
    assert len(paired) == 1 and paired[0].copies == 2
    assert len(singles) == 1 and singles[0].copies == 2


# --------------------------------------------------------------------------- O2 binding


def _luks_memory(*headers):
    """Physical memory with LUKS headers at 0x10000, 0x20000, ...; returns (read, hits, index)."""
    return _luks_blob_memory(*((LUKS_FIXTURES / ("%s.hdr.bin" % name)).read_bytes() for name in headers))


def _luks_blob_memory(*blobs):
    """``_luks_memory`` for header images given as bytes."""
    memory = bytearray(_rand((len(blobs) + 2) * 0x10000))
    hits = []
    for number, blob in enumerate(blobs, 1):
        memory[number * 0x10000:number * 0x10000 + len(blob)] = blob
        hits.append((number * 0x10000, luks.LUKS_MAGIC))

    def read(address, length):
        data = bytes(memory[address:address + length])
        return data if len(data) == length else None
    return dmcrypt.build_luks_index(read, hits, None)


def _xts_candidate(key: bytes, known: bool = True) -> aes_scan.Candidate:
    return aes_scan.Candidate("xts", key, "__xts-aes-aesni" if known else "adjacent", (0x1000, 0x1200), known, True)


def test_luks_target_reads_cipher_and_key_size():
    index = _luks_memory("luks1-xts", "luks1-essiv")
    targets = {t.cipher: t for t in nosym.luks_targets(index)}
    assert (targets["aes-xts-plain64"].kind, targets["aes-xts-plain64"].key_bytes) == ("xts", 64)
    essiv = targets["aes-cbc-essiv:sha256"]
    assert (essiv.kind, essiv.key_bytes, essiv.ivmode) == ("essiv", 32, "essiv:sha256")


def test_o2_binds_the_true_xts_pair_and_skips_decoys():
    index = _luks_memory("luks1-xts")
    target = nosym.luks_targets(index)[0]
    truth = _gt("luks1-xts")
    decoys = [_xts_candidate(_rand(64)) for _ in range(2)]
    binding = nosym.bind_luks(index, target, decoys + [_xts_candidate(truth)], [])
    assert binding.key == truth and binding.o2[0] == "pass" and binding.tries == 3
    record = nosym.binding_row(binding)
    assert record.verdict.status == dmcrypt.PROVEN
    assert record.verdict.oracle == "O1+O2:luks-digest"
    assert record.uuid == target.header.uuid


def test_o2_settles_an_unknown_half_order():
    index = _luks_memory("luks1-xts")
    truth = _gt("luks1-xts")
    swapped = aes_scan.swap_halves(truth)
    binding = nosym.bind_luks(index, nosym.luks_targets(index)[0], [_xts_candidate(swapped, False)], [])
    assert binding.key == truth and binding.tries == 2
    assert "swapped" in nosym.binding_row(binding).detail


def _luks1_aes192_xts_header(key48: bytes, iterations: int = 1000) -> bytes:
    """The luks1-xts header re-keyed for AES-192-XTS: key_bytes 48, mk_digest of ``key48``."""
    blob = bytearray((LUKS_FIXTURES / "luks1-xts.hdr.bin").read_bytes())
    salt = bytes(blob[132:164])
    struct.pack_into(">I", blob, 108, len(key48))
    blob[112:132] = hashlib.pbkdf2_hmac("sha256", key48, salt, iterations, 20)
    struct.pack_into(">I", blob, 164, iterations)
    return bytes(blob)


def test_o2_binds_an_aes192_xts_pair_of_24_byte_schedules():
    """Two AES-192 schedules at the AES-NI 496-byte distance pair into a 48-byte XTS key."""
    data, tweak = _rand(24), _rand(24)
    paired, singles = aes_scan.build_candidates(
        _schedule_hits((0x1000, tweak), (0x1000 + 496, data)), nosym.nosym_xts_layouts())
    assert [(c.kind, c.key, c.layout, c.order_known) for c in paired] == [
        ("xts", data + tweak, "__xts-aes-aesni", True)] and singles == []
    index = _luks_blob_memory(_luks1_aes192_xts_header(data + tweak))
    target = nosym.luks_targets(index)[0]
    assert (target.kind, target.key_bytes, target.cipher) == ("xts", 48, "aes-xts-plain64")
    decoys = [_xts_candidate(_rand(48))]
    binding = nosym.bind_luks(index, target, decoys + paired, [])
    assert binding.key == data + tweak and binding.o2[0] == "pass" and binding.tries == 2
    record = nosym.binding_row(binding)
    assert (record.verdict.status, record.verdict.oracle) == (dmcrypt.PROVEN, "O1+O2:luks-digest")


def test_o2_binds_an_essiv_key_and_falls_back_to_unpaired_schedules():
    index = _luks_memory("luks1-essiv")
    target = nosym.luks_targets(index)[0]
    truth = _gt("luks1-essiv")
    single = aes_scan.Candidate("single", truth, "single", (0x3000,), True, False)
    binding = nosym.bind_luks(index, target, [], [single])
    assert binding.key == truth
    assert nosym.binding_row(binding).verdict.oracle == "O1:key_enc+O2:luks-digest"


def test_no_matching_candidate_is_a_none_row_never_proven():
    index = _luks_memory("luks1-xts")
    target = nosym.luks_targets(index)[0]
    binding = nosym.bind_luks(index, target, [_xts_candidate(_rand(64))], [])
    assert binding.key is None and binding.o2[0] == "fail"
    record = nosym.binding_row(binding)
    assert record.verdict.status == dmcrypt.NONE and record.verdict.key is None
    empty = nosym.bind_luks(index, target, [], [])
    assert empty.o2[0] == "n/a" and empty.tries == 0


def test_pbkdf2_runs_are_capped_per_uuid():
    index = _luks_memory("luks1-xts")
    target = nosym.luks_targets(index)[0]
    decoys = [_xts_candidate(_rand(64)) for _ in range(5)]
    binding = nosym.bind_luks(index, target, decoys + [_xts_candidate(_gt("luks1-xts"))], [], max_tries=2)
    assert binding.key is None and binding.tries == 2 and binding.untried == 4
    assert "not tried" in nosym.binding_row(binding).detail


def test_non_aes_luks_cipher_is_not_tested():
    index = _luks_memory("luks1-xts")
    target = nosym.luks_targets(index)[0]
    target.kind = ""
    binding = nosym.bind_luks(index, target, [_xts_candidate(_gt("luks1-xts"))], [])
    assert binding.tries == 0 and binding.o2[0] == "n/a"


def test_unbound_candidates_are_unverified_nosymbols_and_bound_ones_are_not_repeated():
    index = _luks_memory("luks1-xts")
    truth, decoy = _gt("luks1-xts"), _rand(64)
    paired = [_xts_candidate(truth), _xts_candidate(decoy)]
    bindings = [nosym.bind_luks(index, t, paired, []) for t in nosym.luks_targets(index)]
    records = nosym.nosym_rows(bindings, paired)
    assert [(r.verdict.status, r.verdict.key) for r in records] == [
        (dmcrypt.PROVEN, truth), (dmcrypt.UNVERIFIED, decoy)]
    assert records[1].verdict.oracle == "unverified:nosymbols"
    assert records[1].cipher == "xts(aes)"


# --------------------------------------------------------------------------- the plugin


class BarePlugin(dmcrypt.DmCrypt):
    """The plugin without a constructed vol3 config: ``config`` is a plain dict."""

    config = None
    open = None


def _grid_rows(grid):
    rows = []
    grid.populate(lambda node, _acc: rows.append(tuple(node.values)), None)
    return rows


def _plugin(context, **config):
    plugin = object.__new__(BarePlugin)
    plugin.config = {"nosymbols": True, **config}
    plugin._context = context
    plugin._progress_callback = None
    plugin.byteorder = "little"
    return plugin


def _scene():
    """Physical memory with the LUKS1-xts volume (AES-NI pair), the LUKS1-essiv volume
    (essiv template schedules), a VeraCrypt-like xts pair and decoys."""
    mem = Phys(48 * PAGE)
    xts_key, essiv_key = _gt("luks1-xts"), _gt("luks1-essiv")
    mem.put(0x1000, _ctx(xts_key[32:]))  # aesni_xts_ctx: tweak_ctx @0
    mem.put(0x1000 + 496, _ctx(xts_key[:32]))  # crypt_ctx @496
    mem.put(0x3000, _ctx(essiv_key))  # __cbc-aes-aesni ctx
    mem.put(0x7400, _ctx(hashlib.sha256(essiv_key).digest()))  # the essiv IV-key cipher
    vera = _rand(64)
    mem.put(0x9000, _ctx(vera[32:]))
    mem.put(0x9000 + 496, _ctx(vera[:32]))
    mem.put(0xB000, _ctx(_rand(16)))  # unpaired decoy
    for number, name in enumerate(("luks1-xts", "luks1-essiv"), 1):
        blob = (LUKS_FIXTURES / ("%s.hdr.bin" % name)).read_bytes()
        mem.put(0x10000 * number, blob)
    return mem, xts_key, essiv_key, vera


def test_nosymbols_end_to_end_on_synthetic_physical_memory():
    mem, xts_key, essiv_key, vera = _scene()
    context, layer = mem.layer()
    records, summary = nosym.collect(context, layer)
    proven = {r.verdict.key: r for r in records if r.verdict.status == dmcrypt.PROVEN}
    assert set(proven) == {xts_key, essiv_key}
    assert proven[xts_key].cipher == "aes-xts-plain64"
    unverified = [r for r in records if r.verdict.status == dmcrypt.UNVERIFIED]
    assert [r.verdict.key for r in unverified] == [vera]
    assert (summary["schedules"], summary["xts"], summary["essiv"], summary["luks"]) == (7, 2, 1, 2)
    plugin = _plugin(context, verbose=True, primary="phys")
    rows = _grid_rows(plugin._run_nosymbols())
    assert rows[0][0] == "mode: nosymbols" and "7 AES schedules" in rows[0][10]
    assert all(len(row) == len(plugin._columns()) for row in rows)
    assert {row[11] for row in rows[1:]} == {"O1+O2:luks-digest", "unverified:nosymbols"}


def test_nosymbols_max_bytes_caps_the_scan():
    mem, xts_key, _essiv, _vera = _scene()
    context, layer = mem.layer()
    scan = nosym.scan_physical(context, layer, max_bytes=0x2000)
    assert scan.size == 0x2000 and [h.address for h in scan.schedules] == [0x1000, 0x1000 + 496]
    assert scan.luks_hits == []  # the LUKS headers at 0x10000 / 0x20000 are past the cap
    assert [a for a, _n in nosym.scan_physical(context, layer).luks_hits] == [0x10000, 0x20000]


def test_exports_write_proven_keys_only_and_refuse_dm_table_formats():
    mem, xts_key, essiv_key, vera = _scene()
    context, layer = mem.layer()
    written = {}

    class Sink(io.BytesIO):
        def __init__(self, name):
            super().__init__()
            self.name = name

        def __exit__(self, *exc):
            written[self.name] = self.getvalue()
            return False

    plugin = _plugin(context, export="masterkey")
    plugin.open = Sink
    records, _summary = nosym.collect(context, layer)
    plugin._nosym_export(records)
    assert sorted(written.values()) == sorted([xts_key, essiv_key])
    written.clear()
    plugin.config["export_unverified"] = True
    plugin._nosym_export(records)
    assert vera in written.values()
    written.clear()
    plugin.config["export"] = "dmsetup"
    plugin._nosym_export(records)
    assert written == {}
    plugin.config["export"] = "json"
    plugin._nosym_export(records)
    report = json.loads(written["dmcrypt.json"])
    assert [e["key_hex"] for e in report] == [r.verdict.key.hex() if r.verdict.key else None for r in records]
    assert list(report[0]) == ["name", "uuid", "dm", "crypt_config", "cipher", "key_hex", "status", "source",
                               "oracle", "o2", "o3", "dmsetup", "detail"]
    assert all(e["dmsetup"] is None and e["dm"] == "" for e in report)


# --------------------------------------------------------------------------- requirements


def _requirement_context(**values):
    context = contexts.Context()
    for key, value in values.items():
        context.config[interfaces.configuration.path_join("plugins", "DmCrypt", key)] = value
    return context


def test_symbol_mode_still_requires_the_kernel_and_hints_at_nosymbols(caplog):
    missing = dmcrypt.DmCrypt.unsatisfied(_requirement_context(), "plugins.DmCrypt")
    assert any(path.startswith("plugins.DmCrypt.kernel") for path in missing)
    assert "--nosymbols" in caplog.text


def test_nosymbols_waives_the_kernel_once_a_memory_layer_is_set():
    waived = dmcrypt.DmCrypt.unsatisfied(_requirement_context(nosymbols=True, primary="phys"), "plugins.DmCrypt")
    assert not any(path.startswith("plugins.DmCrypt.kernel") for path in waived)
    no_layer = dmcrypt.DmCrypt.unsatisfied(_requirement_context(nosymbols=True), "plugins.DmCrypt")
    assert any(path.startswith("plugins.DmCrypt.kernel") for path in no_layer)  # keeps the stacker running


def test_kernel_requirement_is_not_optional():
    by_name = {r.name: r for r in dmcrypt.DmCrypt.get_requirements()}
    assert not by_name["kernel"].optional
    assert by_name["primary"].optional and by_name["nosymbols"].optional
