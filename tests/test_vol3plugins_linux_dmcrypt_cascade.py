"""``linux.dmcrypt`` cipher cascades: stacked dm-crypt devices proven as one chain.

The layout of cryptsetup ``open --type tcrypt --veracrypt`` on an AES-Twofish-Serpent container
(lib/tcrypt/tcrypt.c ``TCRYPT_activate``): ``vc_2`` (aes-xts on the loop device at the data
offset), ``vc_1`` (twofish-xts on ``vc_2`` at 0), ``vc`` (serpent-xts on ``vc_1`` at 0), every
layer with iv_offset 256.  Plaintext is encrypted top -> bottom (serpent first, aes last) with
``blockmodes.dm_encrypt_unit`` / ``aes.xts_encrypt``; the page caches are the ``Pages`` dicts of
the O3 tests.
"""

from dataclasses import replace
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.linux import dmcrypt  # noqa: E402
from memdiver.vol3plugins.linux.secrets import aes, blockmodes, serpent, twofish  # noqa: E402
from memdiver.vol3plugins.linux.secrets import offsets as dm_offsets  # noqa: E402
from tests.test_vol3plugins_linux_dmcrypt import BarePlugin  # noqa: E402
from tests.test_vol3plugins_linux_dmcrypt_o3 import (CIPHER_MAP, PLAIN_MAP, FakeReader, Pages,  # noqa: E402
                                                     config, head, noise)

FACTORIES = {"serpent": serpent.new, "twofish": twofish.new}
KEYS = {"aes": bytes(range(0x20, 0x60)), "twofish": bytes(range(0x60, 0xA0)), "serpent": bytes(range(0xA0, 0xE0))}
WRONG = bytes(range(0x01, 0x41))
LOOP_START = 256  # the VeraCrypt data offset, in 512-byte sectors


def layer_cfg(name, dev_name, start=0, sector_size=512):
    return replace(config("%s-xts-plain64" % name, sector_size=sector_size, iv_offset=256, start=start),
                   dev_name=dev_name)


def record(name, cfg, devt, minor_targets=1, begin=0, length=1 << 20, key=None, o1="O1:schedule",
           order_known=True):
    key = KEYS[cfg.cipher_string.split("-")[0]] if key is None else key
    recovery = dmcrypt.Recovery(key, "tfm-schedule", o1, "", order_known) if key else None
    return {"device": dmcrypt.DmDevice(name, "", "dm-%s" % devt.split(":")[1], 1, 0, devt, minor_targets),
            "cfg": cfg, "index": 0, "begin": begin, "length": length, "recovery": recovery,
            "verdict": dmcrypt.decide(recovery), "discards": 0,
            "line": lambda key_hex, cfg=cfg: "0 %d crypt %s %s 256 %s %d" % (
                length, cfg.cipher_string, key_hex, cfg.dev_name, cfg.start)}


def veracrypt_records(**keys):
    """``[vc_2 (aes), vc_1 (twofish), vc (serpent)]`` bottom -> top, dev_t 253:0..2."""
    return [record("vc_2", layer_cfg("aes", "7:0", LOOP_START), "253:0", key=keys.get("aes")),
            record("vc_1", layer_cfg("twofish", "253:0"), "253:1", key=keys.get("twofish")),
            record("vc", layer_cfg("serpent", "253:1"), "253:2", key=keys.get("serpent"))]


def encrypt_layer(cfg, data, first_sector):
    """One layer's dm-crypt write of ``data`` at target sector ``first_sector``."""
    name, size, out = cfg.cipher_string.split("-")[0], cfg.sector_size, b""
    for start in range(0, len(data), size):
        iv_sector = aes.dm_iv_sector(first_sector + start // 512, cfg.iv_offset, size)
        unit = data[start:start + size]
        out += (aes.xts_encrypt(KEYS[name], iv_sector, unit, sector_size=size) if name == "aes" else
                blockmodes.dm_encrypt_unit(FACTORIES[name], KEYS[name], cfg.cipher_string, iv_sector, unit))
    return out


def layers_of(records):
    return [dmcrypt.CascadeLayer(r["cfg"], r["begin"], r["length"], False, r["device"].name) for r in records]


def stacked_pages(records, plaintext, resident_plain=(1,)):
    """Encrypt top -> bottom; the bottom ciphertext lands in the loop backing file cache."""
    layers = layers_of(records)
    shifts = dmcrypt.cascade_shifts(layers)
    data = plaintext
    for layer, shift in reversed(list(zip(layers, shifts))):
        data = encrypt_layer(layer.cfg, data, shift)
    pages = Pages()
    pages.add_bytes(CIPHER_MAP, (layers[0].cfg.start + shifts[0]) * 512, data)
    for index in resident_plain:
        pages.add(PLAIN_MAP, index, plaintext[index * 4096:(index + 1) * 4096])
    return pages


def cascade_prover(records, pages):
    return dmcrypt.CascadeProver(pages.o3(), layers_of(records),
                                 (CIPHER_MAP, records[0]["cfg"].start * 512, "loop-backing"), PLAIN_MAP)


def decided(records, pages):
    return dmcrypt.decide_cascade([r["verdict"] for r in records], [r["recovery"] for r in records],
                                  cascade_prover(records, pages))


PLAINTEXT = bytes(4096) + noise(4096, 21)


# --------------------------------------------------------------------------- chain resolution


def test_chain_resolved_bottom_to_top_by_dev_t_in_any_walk_order():
    records = veracrypt_records()
    lone = record("gt_plain", layer_cfg("aes", "7:3", 0), "253:7")
    chains = dmcrypt.cascade_chains([records[2], lone, records[0], records[1]])
    assert [[r["device"].name for r in chain] for chain in chains] == [["vc_2", "vc_1", "vc"]]


def test_a_non_crypt_lower_dm_device_ends_the_chain():
    """``vc_2`` on a dm ``linear`` (253:9, no crypt record): the chain's bottom is ``vc_2``."""
    records = veracrypt_records()
    records[0]["cfg"] = replace(records[0]["cfg"], dev_name="253:9")
    assert [len(c) for c in dmcrypt.cascade_chains(records)] == [3]
    records[0]["device"].num_targets = 2  # vc_2 has a second (non-crypt) target: no link
    assert [[r["device"].name for r in c] for c in dmcrypt.cascade_chains(records)] == [["vc_1", "vc"]]


def test_single_devices_and_records_without_cfg_are_no_chains():
    records = veracrypt_records()
    records[1]["cfg"] = None
    assert dmcrypt.cascade_chains(records) == []
    assert dmcrypt.cascade_chains([record("x", layer_cfg("aes", "253:0"), "253:0")]) == []  # itself


def test_disk_devt_reads_major_and_first_minor():
    reader, kl = FakeReader(), dmcrypt.KernelLayout()
    reader.put(0x7000 + kl["gendisk.major"], 253, 4)
    reader.put(0x7000 + kl["gendisk.first_minor"], 2, 4)
    assert dmcrypt.disk_devt(reader, kl, 0x7000) == "253:2"
    assert dmcrypt.disk_devt(reader, kl, 0x8000) == "" and dmcrypt.disk_devt(reader, kl, 0) == ""


def test_shifts_follow_start_and_begin():
    records = veracrypt_records()
    records[1]["cfg"] = replace(records[1]["cfg"], start=8)
    records[2]["begin"] = 2
    assert dmcrypt.cascade_shifts(layers_of(records)) == [8, 0, 0]


# --------------------------------------------------------------------------- chain O3 verdicts


def test_three_layer_pair_proves_every_layer():
    records = veracrypt_records()
    verdicts = decided(records, stacked_pages(records, PLAINTEXT))
    assert [(v.status, v.oracle) for v in verdicts] == [("proven", "O1+O3:pagecache-pair:cascade(3)")] * 3
    assert [v.key for v in verdicts] == [KEYS["aes"], KEYS["twofish"], KEYS["serpent"]]
    assert verdicts[0].o3[1].startswith("cascade(3) vc_2>vc_1>vc: ")


def test_unit_0_through_the_chain_is_the_filesystem_head():
    records = veracrypt_records()
    verdicts = decided(records, stacked_pages(records, head("vfat16"), resident_plain=()))
    assert {v.oracle for v in verdicts} == {"O1+O3:vfat:cascade(3)"}


def test_one_wrong_layer_key_is_a_conflict_on_every_layer():
    records = veracrypt_records(twofish=WRONG)
    pages = stacked_pages(veracrypt_records(), PLAINTEXT)
    verdicts = decided(records, pages)
    assert [(v.status, v.oracle, v.o3[0]) for v in verdicts] == [("conflict", "conflict:pagecache", "fail")] * 3


def test_a_missing_layer_key_leaves_the_others_partial():
    records = veracrypt_records(twofish=b"")
    verdicts = decided(records, stacked_pages(veracrypt_records(), PLAINTEXT))
    assert [(v.status, v.oracle) for v in verdicts] == [
        ("unverified", "unverified:partial-key"), ("none", "none"), ("unverified", "unverified:partial-key")]
    assert verdicts[0].o3 == ("n/a", "cascade(3): layer 1 (bottom = 0) has no key", "")


def test_nothing_resident_keeps_the_single_device_verdicts():
    records = veracrypt_records()
    before = [r["verdict"] for r in records]
    assert decided(records, Pages()) == before


def test_chain_of_two_with_offsets_and_mixed_sector_sizes():
    bottom = record("c_1", layer_cfg("aes", "7:0", LOOP_START, sector_size=4096), "253:4")
    top = record("c", layer_cfg("serpent", "253:4", start=8), "253:5")
    records = [bottom, top]
    assert dmcrypt.cascade_chains([top, bottom]) == [records]
    verdicts = decided(records, stacked_pages(records, PLAINTEXT))
    assert [v.oracle for v in verdicts] == ["O1+O3:pagecache-pair:cascade(2)"] * 2


def test_the_chain_settles_an_unknown_xts_half_order():
    records = veracrypt_records()
    swapped = KEYS["serpent"][32:] + KEYS["serpent"][:32]
    records[2] = record("vc", layer_cfg("serpent", "253:1"), "253:2", key=swapped, order_known=False)
    verdicts = decided(records, stacked_pages(veracrypt_records(), PLAINTEXT))
    assert (verdicts[2].status, verdicts[2].key) == ("proven", KEYS["serpent"])


def test_an_o2_result_is_never_overturned():
    records = veracrypt_records(aes=WRONG)
    records[0]["verdict"] = replace(records[0]["verdict"], oracle="O1+O2:luks-digest", o2=("pass", "", 1))
    verdicts = decided(records, stacked_pages(veracrypt_records(), PLAINTEXT))
    assert (verdicts[0].status, verdicts[0].oracle, verdicts[0].o3[0]) == ("proven", "O1+O2:luks-digest", "fail")
    assert verdicts[1].status == "conflict"


# --------------------------------------------------------------------------- the plugin


def _plugin(monkeypatch, pages):
    plugin = object.__new__(BarePlugin)
    plugin.config, plugin.reader = {}, None
    plugin.offsets = dm_offsets.DM_CRYPT_OFFSETS[("aarch64", "6.8.0-136-generic")]
    plugin._o3_cipher = lambda layout, cfg: ((CIPHER_MAP, cfg.start * 512, "loop-backing"), "ok")
    monkeypatch.setattr(dmcrypt, "plaintext_source", lambda reader, layout, device: PLAIN_MAP)
    return plugin


def test_plugin_re_decides_the_chain_and_leaves_a_lone_device_alone(monkeypatch):
    records = veracrypt_records()
    lone = record("gt_plain", layer_cfg("aes", "7:3", 0), "253:7")
    pages = stacked_pages(records, PLAINTEXT)
    plugin = _plugin(monkeypatch, pages)
    plugin._apply_cascades(records + [lone], ({}, pages.o3(), ""), ())
    assert {r["verdict"].oracle for r in records} == {"O1+O3:pagecache-pair:cascade(3)"}
    assert (lone["verdict"].status, lone["verdict"].oracle) == ("proven", "O1:schedule")


def test_dmsetup_export_stays_one_line_per_layer(monkeypatch):
    records = veracrypt_records()
    pages = stacked_pages(records, PLAINTEXT)
    plugin = _plugin(monkeypatch, pages)
    plugin._apply_cascades(records, ({}, pages.o3(), ""), ())
    written = {}

    class Sink(SimpleNamespace):
        def __enter__(self):
            return self

        def write(self, data):
            written["dmsetup"] = data

        def __exit__(self, *exc):
            return False

    plugin.open = lambda name: Sink()
    plugin._export_dmsetup(records)
    lines = written["dmsetup"].decode().splitlines()
    assert [line.split(":")[0] for line in lines] == ["vc_2", "vc_1", "vc"]
    assert KEYS["twofish"].hex() in lines[1] and " 253:0 0" in lines[1]
