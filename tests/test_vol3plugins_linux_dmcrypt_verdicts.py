"""``linux.dmcrypt`` verdict and export hardening (review findings R1-1 .. R1-5).

* R1-1: a volume key the AES schedules hold only in part (tcw / lmk / elephant / authenc keep
  IV seed, whitening, Elephant or MAC key bytes outside every cipher transform) is never
  ``proven`` by O1 and never exported as proven.
* R1-2: an O3 ``fail`` on an O1-proven key is a ``conflict`` (stale backing page), not a reject.
* R1-3: a LUKS header whose PBKDF2 was refused (iteration cap / budget) is ``n/a``, not ``fail``.
* R1-4: ``--export dmsetup`` writes proven lines only, unless ``--export-unverified``.
* R1-5: distinct resident header contents per UUID are capped.
"""

import io
import logging
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.linux import dmcrypt  # noqa: E402
from memdiver.vol3plugins.linux.secrets import luks  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
LUKS1_ESSIV = (REPO / "tests" / "fixtures" / "luks" / "luks1-essiv.hdr.bin").read_bytes()
LUKS1_UUID = "e874df6dee9d4aa2a68a59c723d1b3c6"
LUKS1_DM_UUID = "CRYPT-LUKS1-%s-v" % LUKS1_UUID
LUKS1_SALT, LUKS1_ITER = 132, 164  # phdr.mkDigestSalt / phdr.mkDigestIterations
KEY32 = bytes(range(0x10, 0x30))
KEY64 = bytes(range(0x40, 0x80))


def config(cipher, key_size, tfms_count=1, key_parts=None, tail=b""):
    spec = luks.parse_cipher_spec(cipher, key_size)
    return dmcrypt.CryptConfig(
        address=0, dev_name="7:0", disk_name="loop0", start=0, cipher_string=cipher, spec=spec,
        key_string=None, cipher_auth=None, iv_offset=0, sector_size=512, tfms=0,
        tfms_count=tfms_count, key_size=key_size,
        key_parts=spec.key_parts if key_parts is None else key_parts, flags=0, cipher_flags=0,
        on_disk_tag_size=0, key_tail=tail or bytes(key_size))


def schedule_part(key):
    return dmcrypt.KeyPart(key, True, True, "1 schedule (aes-generic)")


def passes_for(good_key):
    return lambda key: ("pass", "ok", 1) if key == good_key else ("fail", "digest mismatch", 1)


# --------------------------------------------------------------------------- R1-1 partial keys


@pytest.mark.parametrize("cipher, key_size", [("aes-cbc-tcw", 64), ("aes-cbc-lmk", 48),
                                              ("aes-cbc-elephant", 64)])
def test_r1_1_short_schedule_key_is_never_proven(cipher, key_size):
    cfg = config(cipher, key_size)
    recovery = dmcrypt._merge_parts([schedule_part(KEY32)], cfg)
    assert recovery.partial and "PARTIAL KEY" in recovery.detail
    assert "schedules hold 32 of %d key bytes" % key_size in recovery.detail
    verdict = dmcrypt.decide(recovery)
    assert (verdict.status, verdict.oracle) == ("unverified", "unverified:partial-key")
    # a short key cannot be checked by O2 / O3 at all: they are not even called with it
    called = []
    verdict = dmcrypt.decide(recovery, lambda k: called.append(k) or ("pass", "", 1), (),
                             lambda k: called.append(k) or ("pass", "", "vfat"))
    assert verdict.status == "unverified" and called == []


def test_r1_1_authenc_mac_key_beyond_the_cipher_key_is_reported_missing():
    cfg = config("aes-xts-plain64", 96)  # capi:authenc(hmac(sha256),xts(aes)): 64 cipher + 32 MAC
    assert dmcrypt.missing_key_material(64, cfg) == "schedules hold 64 of 96 key bytes"
    recovery = dmcrypt._merge_parts([dmcrypt.KeyPart(KEY64, True, True, "xts")], cfg)
    assert dmcrypt.decide(recovery).oracle == "unverified:partial-key"


def test_r1_1_extra_key_parts_block_o1_even_at_full_length():
    cfg = config("aes-cbc-lmk", 32, tfms_count=1, key_parts=2)
    assert "1 key part(s) beyond the 1 cipher transform(s)" in dmcrypt.missing_key_material(32, cfg)
    recovery = dmcrypt._merge_parts([schedule_part(KEY32)], cfg)
    assert dmcrypt.decide(recovery).oracle == "unverified:partial-key"


def test_r1_1_tail_completing_the_schedule_key_needs_o2_or_o3():
    full = KEY32 + bytes(range(0xA0, 0xC0))
    recovery = dmcrypt._merge_parts([schedule_part(KEY32)], config("aes-cbc-tcw", 64, tail=full))
    assert (recovery.key, recovery.source, recovery.conflict) == (full, "crypt_config.key", False)
    assert dmcrypt.decide(recovery).oracle == "unverified:partial-key"
    proven = dmcrypt.decide(recovery, passes_for(full))
    assert (proven.status, proven.key, proven.oracle) == ("proven", full, "O1+O2:luks-digest")
    assert dmcrypt.decide(recovery, passes_for(b"other")).oracle == "rejected:luks-digest"
    by_o3 = dmcrypt.decide(recovery, None, (), lambda k: ("pass", "ok", "ext4") if k == full else ("fail", "", ""))
    assert (by_o3.status, by_o3.oracle) == ("proven", "O1+O3:ext4")
    assert dmcrypt.decide(recovery, None, ["crypto_tfm.__crt_ctx"], lambda k: ("pass", "", "ext4")).status \
        == "unverified"


def test_r1_1_tail_disagreeing_with_the_schedule_bytes_is_a_partial_conflict():
    other = bytes(range(0xC0, 0x100))
    recovery = dmcrypt._merge_parts([schedule_part(KEY32)], config("aes-cbc-tcw", 64, tail=other))
    assert recovery.conflict and recovery.key == KEY32 and "CONFLICT" in recovery.detail
    assert dmcrypt.decide(recovery).oracle == "unverified:partial-key"
    tail_wins = dmcrypt.decide(recovery, passes_for(other))
    assert (tail_wins.status, tail_wins.key, tail_wins.oracle) == ("proven", other, "O2:luks-digest")


def test_r1_1_complete_keys_are_unchanged():
    recovery = dmcrypt._merge_parts([dmcrypt.KeyPart(KEY64, True, True, "xts")], config("aes-xts-plain64", 64))
    assert not recovery.partial and dmcrypt.decide(recovery).oracle == "O1:schedule"
    essiv = dmcrypt._merge_parts([schedule_part(KEY32)], config("aes-cbc-essiv:sha256", 32))
    assert not essiv.partial and dmcrypt.decide(essiv).status == "proven"


# --------------------------------------------------------------------------- R1-2 O3 fail vs O1


def test_r1_2_o3_fail_on_an_o1_key_is_a_conflict_not_a_reject():
    good = dmcrypt.Recovery(KEY64, "tfm-schedule", "O1:schedule", "")
    noise = lambda key: ("fail", "1 resident page pair(s) decrypt to noise (loop)", "")  # noqa: E731
    verdict = dmcrypt.decide(good, None, (), noise)
    assert (verdict.status, verdict.oracle, verdict.o3[0]) == ("conflict", "conflict:pagecache", "fail")
    weak = dmcrypt.Recovery(KEY64, "tfm-schedule", "O1:key_enc", "")
    assert dmcrypt.decide(weak, None, (), noise).status == "conflict"
    no_o1 = dmcrypt.Recovery(KEY64, "crypt_config.key", "", "")
    assert dmcrypt.decide(no_o1, None, (), noise).oracle == "rejected:pagecache"


# --------------------------------------------------------------------------- R1-3 refused PBKDF2


def luks1_variant(salt_byte=0, iterations=None):
    head = bytearray(LUKS1_ESSIV[:dmcrypt.PAGE])
    head[LUKS1_SALT] = salt_byte
    if iterations is not None:
        struct.pack_into(">I", head, LUKS1_ITER, iterations)
    return bytes(head)


def index_of(pages):
    memory = b"".join(pages)

    def read(address, length):
        data = memory[address:address + length]
        return data if len(data) == length else None
    hits = [(i * dmcrypt.PAGE, luks.LUKS_MAGIC) for i in range(len(pages))]
    return dmcrypt.build_luks_index(read, hits, [LUKS1_UUID])


def test_r1_3_refused_pbkdf2_is_not_applicable_and_keeps_an_o1_proof():
    index = index_of([luks1_variant(iterations=30_000_000)])
    o2 = dmcrypt.prove_o2(index, LUKS1_DM_UUID, KEY32)
    assert o2[0] == "n/a" and o2[1].startswith("PBKDF2 refused or undecided, key not tested")
    good = dmcrypt.Recovery(KEY32, "tfm-schedule", "O1:schedule", "")
    verdict = dmcrypt.decide(good, lambda k: dmcrypt.prove_o2(index, LUKS1_DM_UUID, k))
    assert (verdict.status, verdict.oracle, verdict.o2[0]) == ("proven", "O1:schedule", "n/a")


def test_r1_3_one_tested_header_still_fails_a_wrong_key():
    index = index_of([luks1_variant(1, iterations=30_000_000), luks1_variant(2, iterations=1000)])
    assert len(index.for_uuid(LUKS1_UUID)) == 2
    assert dmcrypt.prove_o2(index, LUKS1_DM_UUID, KEY32)[0] == "fail"


# --------------------------------------------------------------------------- R1-5 header cap


def test_r1_5_distinct_header_contents_per_uuid_are_capped(caplog):
    cap = dmcrypt.MAX_LUKS_CONTENTS_PER_UUID
    pages = [luks1_variant(i, iterations=1000) for i in range(cap + 4)] + [luks1_variant(0, iterations=1000)]
    with caplog.at_level(logging.WARNING):
        index = index_of(pages)
    kept = index.for_uuid(LUKS1_UUID)
    assert len({repr(h) for _a, h in kept}) == cap
    assert len(kept) == cap + 1  # a copy of a known content is still kept (no extra PBKDF2)
    assert any("more than %d distinct" % cap in r.getMessage() for r in caplog.records)


# --------------------------------------------------------------------------- R1-4 dmsetup export


class _BarePlugin(dmcrypt.DmCrypt):
    """The plugin without a vol3 context: ``config`` becomes a plain attribute."""

    config = None
    open = None


class _Sink(io.BytesIO):
    written = {}

    def __init__(self, name):
        super().__init__()
        self.name = name

    def __exit__(self, *exc):
        _Sink.written[self.name] = self.getvalue().decode("ascii")


def _records():
    rows = []
    for name, status, key in (("good", "proven", KEY64), ("bad", "rejected", KEY32),
                              ("short", "unverified", KEY32), ("none", "none", None)):
        verdict = dmcrypt.Verdict(status, status if status != "unverified" else "unverified:partial-key", key, "x")
        rows.append({"device": SimpleNamespace(name=name), "cfg": object(), "verdict": verdict,
                     "line": lambda key_hex: "0 8 crypt aes-xts-plain64 %s 0 7:0 0" % (key_hex or "-")})
    rows.append({"device": SimpleNamespace(name="nocfg"), "cfg": None, "verdict": dmcrypt.Verdict("none", "none", None, "")})
    return rows


def _export(unverified):
    plugin = object.__new__(_BarePlugin)
    plugin.config = {"export": "dmsetup", "export_unverified": unverified}
    plugin.open = _Sink
    _Sink.written.clear()
    plugin._export(_records())
    return _Sink.written["dmcrypt.dmsetup.txt"].splitlines()


def test_r1_4_dmsetup_export_is_proven_only_by_default():
    assert _export(False) == ["good: 0 8 crypt aes-xts-plain64 %s 0 7:0 0" % KEY64.hex()]


def test_r1_4_export_unverified_marks_each_unproven_line_with_its_status():
    lines = _export(True)
    assert lines[0] == "good: 0 8 crypt aes-xts-plain64 %s 0 7:0 0" % KEY64.hex()
    assert lines[1:] == [
        "# status: bad rejected (rejected)", "bad: 0 8 crypt aes-xts-plain64 %s 0 7:0 0" % KEY32.hex(),
        "# status: short unverified (unverified:partial-key)",
        "short: 0 8 crypt aes-xts-plain64 %s 0 7:0 0" % KEY32.hex(),
        "# status: none none (none)", "none: 0 8 crypt aes-xts-plain64 - 0 7:0 0"]
