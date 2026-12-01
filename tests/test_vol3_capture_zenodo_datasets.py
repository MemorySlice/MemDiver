"""tools/vol3_capture/zenodo_*.py + the dataset commands of package_zenodo.py (synthetic data only).

Needles, identities and keys below are invented for the test; no real value appears.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools" / "vol3_capture"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


pkg = _load("_package_zenodo_datasets", TOOLS / "package_zenodo.py")
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
zn = _load("zenodo_needles", TOOLS / "zenodo_needles.py")
zp = _load("zenodo_patch", TOOLS / "zenodo_patch.py")
zt = _load("zenodo_tree", TOOLS / "zenodo_tree.py")
zc = _load("zenodo_commands", TOOLS / "zenodo_commands.py")

needs_rg = pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep not on PATH")
needs_xz = pytest.mark.skipif(shutil.which("xz") is None, reason="xz not on PATH")
WORD = "quokkahost"                        # synthetic identity
SECRET = bytes(range(7, 7 + 200)) * 3      # synthetic 600-byte "token" (> EXACT_MAX)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _spec(tmp_path: Path, needles, ranges=()) -> Path:
    path = tmp_path / "needles.json"
    path.write_text(json.dumps({"schema": zn.NEEDLE_SCHEMA, "needles": needles, "ranges": list(ranges)}))
    return path


# --------------------------------------------------------------------------- needles: loading


def test_text_needle_file_gives_folded_ascii_and_utf16_needles(tmp_path):
    f = tmp_path / "words.txt"
    f.write_text("# comment\n\nQuokkaHost\n")
    ns = zn.load_needles([f])
    assert [(n.enc, n.data, n.fold) for n in ns.needles] == [
        ("ascii", b"quokkahost", True), ("utf16le", "quokkahost".encode("utf-16-le"), True)]
    assert all(n.label == "words.txt:3" and n.category == "identity" for n in ns.needles)


def test_json_needle_file_reads_hex_text_rules_replacements_and_ranges(tmp_path):
    spec = _spec(tmp_path, [
        {"label": "box", "text": "Quokka-7", "replacement": "Xxxxxx-0", "rule": {"succ_not": ["word"]}},
        {"label": "key", "category": "secret", "hex": "00ff10"},
    ], [{"file": "img.raw", "start": 4, "end": 9, "label": "hk"}])
    ns = zn.load_needles([spec])
    assert [n.enc for n in ns.needles] == ["ascii", "utf16le", "bin"]
    assert ns.needles[0].replacement == "Xxxxxx-0" and ns.needles[0].original == "Quokka-7"
    assert ns.needles[0].rule == {"succ_not": ["word"]}
    assert ns.needles[2].data == b"\x00\xff\x10" and ns.needles[2].category == "secret"
    assert ns.ranges == [{"file": "img.raw", "start": 4, "end": 9, "label": "hk"}]


def test_json_needle_file_refuses_a_replacement_of_another_length_and_a_foreign_schema(tmp_path):
    with pytest.raises(ValueError):
        zn.load_needles([_spec(tmp_path, [{"text": "abc", "replacement": "ab"}])])
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "other/1", "needles": []}))
    with pytest.raises(ValueError):
        zn.load_needles([bad])


def test_host_path_needles_are_case_insensitive_identity_like_needles():
    ns = zn.host_path_needles(zn.NeedleSet(), ["/Users/someone"])
    assert {n.category for n in ns.needles} == {"host_path"} and all(n.fold for n in ns.needles)


# --------------------------------------------------------------------------- needles: anchors


def test_exact_needle_anchors_whole_and_newline_needle_anchors_its_longest_piece():
    ns = zn.NeedleSet()
    zn.add_text_needle(ns, "a", "quokkahost", encodings=("ascii",))
    zn.add_text_needle(ns, "b", "ab\nlongerpiece!", fold=False, encodings=("ascii",))
    anchors = zn.build_anchors(ns.needles)
    assert anchors[(True, b"quokkahost")] == [(0, 0)]
    assert anchors[(False, b"longerpiece!")] == [(1, 3)]


def test_long_needle_gets_32_byte_anchors_every_stride_plus_the_tail_slid_off_newlines():
    data = bytearray(b"x" * 600)
    data[256 + 5] = 0x0A                                 # newline inside the second anchor
    ns = zn.NeedleSet()
    ns.add(label="t", category="secret", enc="bin", data=bytes(data))
    anchors = zn.build_anchors(ns.needles)
    positions = sorted(pos for refs in anchors.values() for _nid, pos in refs)
    assert positions[0] == 0 and positions[-1] == 600 - zn.ANCHOR
    assert 256 + 6 in positions                          # slid past the newline
    assert all(b"\n" not in k for _f, k in anchors)


def test_rg_escape_keeps_letters_literal_only_when_folded():
    assert zn.rg_escape(b"Ab\x00", True) == "(?-u:Ab\\x00)"
    assert zn.rg_escape(b"Ab", False) == "(?-u:\\x41\\x62)"


# --------------------------------------------------------------------------- needles: locating


def _two_per_line(tmp_path) -> Path:
    f = tmp_path / "blob.bin"
    f.write_bytes(b"aaQUOKKAHOSTbb quokkahost cc\nxxquokkahost\x00\x01" + b"ab\nlongerpiece!" + b"z" * 10)
    return f


@needs_rg
def test_rg_and_python_report_the_same_offsets_for_several_matches_on_one_line(tmp_path):
    f = _two_per_line(tmp_path)
    ns = zn.NeedleSet()
    zn.add_text_needle(ns, "a", WORD, encodings=("ascii",))
    anchors = zn.build_anchors(ns.needles)
    rg = zn.locate([f], anchors, "rg")[str(f)][True]
    py = zn.locate([f], anchors, "python")[str(f)][True]
    data = f.read_bytes().lower()
    expected = [i for i in range(len(data)) if data.startswith(WORD.encode(), i)]
    assert rg == py == expected == [2, 15, 31]


@needs_rg
def test_a_newline_anchor_is_found_by_rg_with_multiline(tmp_path):
    f = tmp_path / "nl.bin"
    f.write_bytes(b"zz" + b"a\nb" + b"zz")
    anchors = {(False, b"a\nb"): [(0, 0)]}
    assert zn.locate([f], anchors, "rg")[str(f)][False] == [2]
    assert zn.locate([f], anchors, "python")[str(f)][False] == [2]


# --------------------------------------------------------------------------- needles: rules + matching


def test_rule_ok_boundaries_digits_and_neighbour_text():
    buf = b"x Quokka1 7.10.2.3 9 @prompt=db@ db@desktop"
    assert zn.rule_ok(buf, 2, 6, "ascii", {"succ_not": ["word"]}) is False         # followed by '1'
    assert zn.rule_ok(buf, 2, 6, "ascii", {"pred_not": ["word", ".-"]}) is True
    ip = buf.index(b"10.2.3")
    assert zn.rule_ok(buf, ip, 6, "ascii", {"pred_not": ["digit", "."], "succ_not": ["digit"]}) is False
    first, second = buf.index(b"db@"), buf.rindex(b"db@")
    rule = {"after_any": ["desktop"], "before_any": ["prompt="]}
    assert zn.rule_ok(buf, first, 3, "ascii", rule) and zn.rule_ok(buf, second, 3, "ascii", rule)
    assert not zn.rule_ok(b"   db@nowhere", 3, 3, "ascii", rule)


def test_rule_ok_reads_utf16_neighbours():
    buf = "aQuokka_".encode("utf-16-le")
    assert zn.rule_ok(buf, 2, 12, "utf16le", {"succ_not": ["word"]}) is False
    assert zn.rule_ok(buf, 2, 12, "utf16le", {"pred_not": ["digit"]}) is True


def test_case_like_keeps_the_case_of_the_found_text():
    assert zn.case_like("quokka-7", "Quokka-7", "Wombat-0") == "wombat-0"
    assert zn.case_like("QUOKKA-7", "Quokka-7", "Wombat-0") == "WOMBAT-0"
    assert zn.case_like("QuoKka-7", "Quokka-7", "Wombat-0") == "WomBat-0"


def test_filler_is_position_relative_and_keeps_utf16_parity():
    assert zn.filler("ascii", 3, 6) == b"actedr"
    assert zn.filler("utf16le", 0, 4) == b"r\x00e\x00"


def test_match_hits_replaces_case_preserving_and_counts_out_of_context_matches():
    ns = zn.NeedleSet()
    zn.add_text_needle(ns, "box", "Quokka-7", replacement="Wombat-0", rule={"succ_not": ["word"]},
                       encodings=("ascii",))
    buf = bytearray(b"pc QUOKKA-7 and quokka-7x")
    anchors = zn.build_anchors(ns.needles)
    patches, rejected = zn.match_hits(buf, ns.needles, anchors, {True: [3, 16]})
    assert patches == [(3, b"WOMBAT-0", 0)]
    assert rejected == {("box", "ascii"): 1}


def test_a_truncated_copy_of_a_long_needle_is_extended_to_its_exact_piece():
    ns = zn.NeedleSet()
    ns.add(label="tok", category="secret", enc="bin", data=SECRET)
    piece = SECRET[100:460]                              # a truncated copy, both ends cut
    buf = b"\xee" * 50 + piece + b"\xee" * 50
    f_anchors = zn.build_anchors(ns.needles)
    offs = sorted(50 + p - 100 for refs in f_anchors.values() for _n, p in refs if 100 <= p <= 460 - zn.ANCHOR)
    patches, _ = zn.match_hits(buf, ns.needles, f_anchors, {False: offs})
    assert patches == [(50, zn.filler("bin", 100, len(piece)), 0)]


def test_find_patches_and_range_patches_on_a_file(tmp_path):
    f = tmp_path / "img.raw"
    f.write_bytes(b"\x00" * 20 + WORD.encode("utf-16-le") + b"\x00" * 20 + b"ZZZZ")
    spec = _spec(tmp_path, [{"label": "h", "text": WORD}], [{"file": "img.raw", "start": 0, "end": 4}])
    ns = zn.load_needles([spec])
    patches, _ = zn.find_patches(f, ns, "python")
    assert [(s, len(b)) for s, b, _n in patches] == [(20, 2 * len(WORD))]
    assert zn.range_patches(ns, f) == [(0, b"reda", -1)]
    counts = zn.summarise(patches + zn.range_patches(ns, f), ns.needles)
    assert counts == {"identity|h|utf16le": 1, "range|range|bin": 1}
    assert WORD not in json.dumps(counts)


# --------------------------------------------------------------------------- protected ranges


def _memmap_csv(tmp_path, rows) -> Path:
    f = tmp_path / "mm.csv"
    f.write_text("TreeDepth,Virtual,Physical,Size,Offset in File,File output\n" +
                 "".join("0,%#x,%#x,%#x,0x0,Disabled\n" % r for r in rows))
    return f


def test_memmap_translator_maps_user_pages_and_skips_kernel_ones(tmp_path):
    tr = zp.memmap_translator(_memmap_csv(tmp_path, [(0x10000, 0x5000, 0x2000), (0xFFFF800000001000, 0x9000, 0x1000)]))
    assert tr(0x10010) == 0x5010 and tr(0x11fff) == 0x6fff
    assert tr(0x12000) is None and tr(0xFFFF800000001000) is None


def test_protected_byte_ranges_split_at_a_non_contiguous_page_boundary(tmp_path):
    tr = zp.memmap_translator(_memmap_csv(tmp_path, [(0x10000, 0x5000, 0x1000), (0x11000, 0x9000, 0x1000)]))
    ranges, unmapped = zp.protected_byte_ranges([0x10ff8], tr, "p", before=16, after=16)
    assert ranges == [(0x5fe8, 0x6000, "p", 0x10ff8), (0x9000, 0x9008, "p", 0x10ff8)]
    assert unmapped == 0
    _, unmapped = zp.protected_byte_ranges([0x11ff8], tr, "p", before=0, after=16)
    assert unmapped == 8


def _minidump(path: Path, mem64, memlist) -> None:
    """MDMP with a Memory64List (``[(va, bytes)]``) and a MemoryList (``[(va, bytes)]``)."""
    body = bytearray(b"\x00" * 32)
    directory_rva = 32
    body += b"\x00" * 24                                 # 2 directory entries
    m64_rva = len(body)
    base = m64_rva + 16 + 16 * len(mem64)
    body += struct.pack("<QQ", len(mem64), base)
    for va, data in mem64:
        body += struct.pack("<QQ", va, len(data))
    for _va, data in mem64:
        body += data
    ml_rva = len(body)
    data_rva = ml_rva + 4 + 16 * len(memlist)
    body += struct.pack("<I", len(memlist))
    for va, data in memlist:
        body += struct.pack("<QII", va, len(data), data_rva)
        data_rva += len(data)
    for _va, data in memlist:
        body += data
    struct.pack_into("<4sIII", body, 0, b"MDMP", 0xA793, 2, directory_rva)
    struct.pack_into("<III", body, directory_rva, 9, 0, m64_rva)
    struct.pack_into("<III", body, directory_rva + 12, 5, 0, ml_rva)
    path.write_bytes(bytes(body))


def test_minidump_ranges_and_translator_cover_both_memory_lists(tmp_path):
    f = tmp_path / "x_pid42.DMP"
    _minidump(f, [(0x7000, b"A" * 0x100), (0x9000, b"B" * 0x80)], [(0x20000, b"C" * 0x40)])
    rs = zp.minidump_ranges(f)
    assert [(size, va) for _o, size, va in rs] == [(0x100, 0x7000), (0x80, 0x9000), (0x40, 0x20000)]
    tr = zp.minidump_translator(f)
    data = f.read_bytes()
    assert data[tr(0x7010)] == ord("A") and data[tr(0x9000)] == ord("B") and data[tr(0x2003f)] == ord("C")
    assert tr(0x7100) is None and tr(0x20040) is None
    (tmp_path / "not.dmp").write_bytes(b"ELF" + b"\x00" * 40)
    with pytest.raises(ValueError):
        zp.minidump_ranges(tmp_path / "not.dmp")


def test_plan_patches_skips_and_reports_a_conflict_and_orders_by_priority():
    patches = [(100, b"x" * 8, 1), (10, b"y" * 4, 0), (200, b"z" * 4, 2)]
    keep, conflicts = zp.plan_patches(patches, [(104, 110, "pid7", 0x1234)], priority=lambda nid: 0 if nid == 1 else 1)
    assert [p[2] for p in keep] == [0, 2]
    assert conflicts == [{"offset": 100, "length": 8, "nid": 1, "protected_label": "pid7", "protected_va": "0x1234"}]
    keep, _ = zp.plan_patches([(50, b"a", 5), (40, b"b", 4)], [], priority=lambda nid: 0 if nid == 5 else 1)
    assert [p[2] for p in keep] == [5, 4]                # identity first, later writes win


def test_clone_and_patch_patches_a_copy_keeps_protected_bytes_and_refuses_overwrite(tmp_path):
    src = tmp_path / "orig.raw"
    src.write_bytes(bytes(range(256)) * 4)
    dst = tmp_path / "out.raw"
    res = zp.clone_and_patch(src, dst, [(10, b"\xaa" * 4, 0)], [(100, 120, "p", 0)])
    out = dst.read_bytes()
    assert out[10:14] == b"\xaa" * 4 and out[:10] == src.read_bytes()[:10] and src.read_bytes()[10] == 10
    assert res["protected_identical"] and res["bytes_written"] == 4 and res["patches"] == 1
    with pytest.raises(FileExistsError):
        zp.clone_and_patch(src, dst, [])
    bad = zp.clone_and_patch(src, tmp_path / "bad.raw", [(105, b"\x00", 0)], [(100, 120, "p", 0)])
    assert bad["protected_identical"] is False


def test_load_vas_accepts_ints_and_hex_strings(tmp_path):
    f = tmp_path / "vas.json"
    f.write_text(json.dumps({"7": [16, "0x20"]}))
    assert zp.load_vas(f) == {7: [16, 32]}


# --------------------------------------------------------------------------- tree datasets


def _wggo_tree(root: Path) -> Path:
    run = root / "run_20990101_000000"
    files = {
        "PROVENANCE.md": b"prov\n", "SHA256SUMS": b"old\n", "residency_initiator.json": b"{}",
        "psk_ground_truth.json": b"{}", "run_experiment.log": b"log",
        "initiator/dumps/1_pre_active.dump": b"\x01" * 300, "initiator/dumps/1_pre_active.dump.maps.txt": b"m",
        "initiator/dumps/.gitkeep": b"", "initiator/captures/wg_initiator_1.pcap": b"pcap",
        "initiator/keylogs/keylog_wireguard-go-initiator.txt": b"k", "initiator/lldb_results/dlv_initiator.log": b"d",
        "initiator/lldb_results/events_wireguard-go-initiator.jsonl": b"{}\n",
        "initiator/lldb_results/crosscheck_initiator.txt": b"c",
    }
    for rel, data in files.items():
        (run / rel).parent.mkdir(parents=True, exist_ok=True)
        (run / rel).write_bytes(data)
    (root / "REDACTION.md").write_text("redaction notes\n")
    return run


def test_wggo_profile_keeps_the_lifecycle_and_drops_pcaps_keylogs_psk_logs_and_old_sums(tmp_path):
    _wggo_tree(tmp_path)
    sel = zt.select_tree(tmp_path, zt.PROFILES["wggo-lifecycle"])
    assert sel["top"] == []           # the private working copy's REDACTION.md stays out; the README describes it
    assert sel["units"]["run_20990101_000000"] == [
        "PROVENANCE.md", "initiator/dumps/1_pre_active.dump", "initiator/dumps/1_pre_active.dump.maps.txt",
        "initiator/lldb_results/crosscheck_initiator.txt",
        "initiator/lldb_results/events_wireguard-go-initiator.jsonl", "residency_initiator.json"]
    assert sum(sel["dropped"].values()) == 8 and sel["dropped"]["REDACTION.md"] == 1


def test_ssh_profile_drops_pcaps_and_bytecode_only(tmp_path):
    for rel in ("S_x/gt.json", "S_x/a.full.msl", "S_x/c.pcap", "rig/__pycache__/m.pyc", "rig/run.sh"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(b"1")
    sel = zt.select_tree(tmp_path, zt.PROFILES["ssh-msl"])
    assert sel["units"] == {"S_x": ["a.full.msl", "gt.json"], "rig": ["run.sh"]}


def test_unit_sums_use_the_dot_slash_layout_sorted(tmp_path):
    (tmp_path / "b").write_bytes(b"2")
    (tmp_path / "a").write_bytes(b"1")
    assert zt.unit_sums(tmp_path, ["b", "a"]).decode() == "%s  ./a\n%s  ./b\n" % (_sha(b"1"), _sha(b"2"))


def test_write_tar_is_deterministic_with_fixed_owner_mtime_and_order(tmp_path):
    (tmp_path / "z.txt").write_bytes(b"z")
    (tmp_path / "a.txt").write_bytes(b"a")
    one, two = io.BytesIO(), io.BytesIO()
    zt.write_tar(one, tmp_path, ["z.txt", "a.txt"], extra={"SHA256SUMS": b"s"})
    (tmp_path / "a.txt").touch()
    zt.write_tar(two, tmp_path, ["a.txt", "z.txt"], extra={"SHA256SUMS": b"s"})
    assert one.getvalue() == two.getvalue()
    members = tarfile.open(fileobj=io.BytesIO(one.getvalue())).getmembers()
    assert [m.name for m in members] == ["SHA256SUMS", "a.txt", "z.txt"]
    assert {(m.uid, m.gid, m.uname, m.gname, m.mtime) for m in members} == {(0, 0, "", "", zt.FIXED_MTIME)}


def test_deterministic_tar_gz_rebuilds_byte_identically_with_a_zero_gzip_mtime(tmp_path):
    src = tmp_path / "demo"
    src.mkdir()
    (src / "tool.lua").write_text("-- demo\n")
    a = zt.deterministic_tar_gz(src, tmp_path / "a.tar.gz", "demo")
    b = zt.deterministic_tar_gz(src, tmp_path / "b.tar.gz", "demo")
    assert a == b and (tmp_path / "a.tar.gz").read_bytes()[4:8] == b"\x00\x00\x00\x00"
    assert tarfile.open(tmp_path / "a.tar.gz").getnames() == ["demo/tool.lua"]


@needs_xz
def test_xz_tar_unit_reports_the_sha256_of_the_decompressed_tar(tmp_path):
    (tmp_path / "f").write_bytes(b"data" * 100)
    info = zt.xz_tar_unit(tmp_path, ["f"], tmp_path / "u.tar.xz", "0")
    assert info["sha256_decompressed"] == _sha(lzma.decompress((tmp_path / "u.tar.xz").read_bytes()))


def test_estimate_sizes_is_exact_for_a_small_set_and_scales_a_sample(tmp_path):
    (tmp_path / "zeros").write_bytes(b"\x00" * 300_000)
    small = zt.estimate_sizes([tmp_path / "zeros"], sample_mib=1)
    assert small["exact"] and small["raw_bytes"] == 300_000 and 0 < small["xz6_bytes"] < 1000
    (tmp_path / "big").write_bytes(bytes(range(256)) * 16384)          # 4 MiB
    big = zt.estimate_sizes([tmp_path / "zeros", tmp_path / "big"], sample_mib=1, block=1 << 18)
    assert not big["exact"] and big["sampled_bytes"] <= 1 << 20 and big["raw_bytes"] == 300_000 + (4 << 20)
    assert 0 < big["xz6_bytes"] < big["gzip6_bytes"] < big["raw_bytes"]


# --------------------------------------------------------------------------- commands


def _run(argv, capsys):
    rc = pkg.main(argv)
    out = capsys.readouterr()
    return rc, out.out + out.err


def test_tree_dry_run_is_clean_and_a_planted_identity_is_refused_without_printing_it(tmp_path, capsys):
    root = tmp_path / "src"
    run = _wggo_tree(root)
    words = tmp_path / "words.txt"
    words.write_text(WORD + "\n")
    argv = ["tree", "--source", str(root), "--profile", "wggo-lifecycle", "--name", "wg", "--dry-run",
            "--needles", str(words), "--host-path", "/Users/someone"]
    rc, text = _run(argv, capsys)
    assert rc == 0 and "1 unit(s), 6 file(s) kept" in text
    (run / "initiator/dumps/1_pre_active.dump").write_bytes(b"\x00" * 10 + WORD.upper().encode("utf-16-le"))
    rc, text = _run(argv, capsys)
    assert rc == 2 and "LEAK" in text and WORD not in text.lower()


@needs_xz
def test_tree_build_writes_unit_tars_with_regenerated_sums_and_record_checksums(tmp_path, capsys):
    root = tmp_path / "src"
    _wggo_tree(root)
    words = tmp_path / "words.txt"
    words.write_text(WORD + "\n")
    out = tmp_path / "out"
    rc, _ = _run(["tree", "--source", str(root), "--profile", "wggo-lifecycle", "--name", "wg", "--out", str(out),
                  "--needles", str(words), "--xz-preset", "0"], capsys)
    assert rc == 0
    assert sorted(p.name for p in out.iterdir()) == ["SHA256SUMS", "SHA256SUMS.decompressed",
                                                     "wg.run_20990101_000000.tar.xz"]
    tar_bytes = lzma.decompress((out / "wg.run_20990101_000000.tar.xz").read_bytes())
    tar = tarfile.open(fileobj=io.BytesIO(tar_bytes))
    names = tar.getnames()
    assert "SHA256SUMS" in names and not any(n.endswith((".pcap", "psk_ground_truth.json")) for n in names)
    sums = tar.extractfile("SHA256SUMS").read().decode()
    assert "%s  ./initiator/dumps/1_pre_active.dump\n" % _sha(b"\x01" * 300) in sums and "keylog" not in sums
    assert "%s  wg.run_20990101_000000.tar\n" % _sha(tar_bytes) in (out / "SHA256SUMS.decompressed").read_text()


def _raw_image(tmp_path: Path) -> Path:
    img = bytearray(b"\x00" * 0x3000)
    img[0x100:0x108] = b"QUOKKA-7"                       # identity in a prompt
    img[0x200:0x208] = b"quokka-7"
    img[0x1010:0x1018] = b"Quokka-7"                     # inside the protected key page
    img[0x2000:0x2000 + len(SECRET)] = SECRET
    f = tmp_path / "image.raw"
    f.write_bytes(bytes(img))
    return f


def _image_inputs(tmp_path):
    spec = _spec(tmp_path, [
        {"label": "box", "text": "Quokka-7", "replacement": "Wombat-0", "encodings": ["ascii"]},
        {"label": "tok", "category": "secret", "hex": SECRET.hex()},
    ])
    mm = _memmap_csv(tmp_path, [(0x400000, 0x1000, 0x1000)])
    vas = tmp_path / "vas.json"
    vas.write_text(json.dumps({"9": [0x400020]}))
    return spec, mm, vas


def test_redact_image_patches_a_clone_skips_the_protected_conflict_and_verifies(tmp_path, capsys):
    img = _raw_image(tmp_path)
    spec, mm, vas = _image_inputs(tmp_path)
    out = tmp_path / "red"
    out.mkdir()
    report = tmp_path / "report.json"
    rc, text = _run(["redact-image", str(img), "--needles", str(spec), "--vas", str(vas), "--memmap", "9=%s" % mm,
                     "--out-dir", str(out), "--report", str(report), "--engine", "python"], capsys)
    data = (out / "image.raw").read_bytes()
    assert data[0x100:0x108] == b"WOMBAT-0" and data[0x200:0x208] == b"wombat-0"
    assert data[0x1010:0x1018] == b"Quokka-7"            # kept: inside the protected range
    assert SECRET[:32] not in data and img.read_bytes()[0x100:0x108] == b"QUOKKA-7"
    entry = json.loads(report.read_text())["image.raw"]
    assert entry["conflicts_skipped"][0]["offset"] == 0x1010 and entry["apply"]["protected_identical"]
    assert entry["verify_leaks"] == 0 and entry["verify_protected_kept"] == 1 and rc == 0
    assert "quokka" not in text.lower()


def test_redact_image_dry_run_writes_nothing_and_reads_a_minidump_pid_from_its_name(tmp_path, capsys):
    dmp = tmp_path / "ssh_pid9.DMP"
    _minidump(dmp, [(0x400000, b"\x00" * 0x10 + b"quokka-7" + b"\x00" * 0x70)], [])
    spec, _mm, vas = _image_inputs(tmp_path)
    rc, text = _run(["redact-image", str(dmp), "--needles", str(spec), "--vas", str(vas), "--dry-run",
                     "--engine", "python"], capsys)
    assert rc == 0 and "0 patch(es), 1 conflict(s) skipped" in text and "protected range(s)" in text
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mm.csv", "needles.json", "ssh_pid9.DMP", "vas.json"]


def test_verify_is_clean_on_a_redacted_file_and_fails_without_printing_values(tmp_path, capsys):
    spec, _mm, _vas = _image_inputs(tmp_path)
    clean = tmp_path / "d" / "clean.bin"
    clean.parent.mkdir()
    clean.write_bytes(b"Wombat-0 " + zn.filler("bin", 0, 600))
    rc, text = _run(["verify", "--needles", str(spec), "--engine", "python", str(clean.parent)], capsys)
    assert rc == 0 and "VERIFY CLEAN" in text
    (clean.parent / "dirty.bin").write_bytes(b"x" + SECRET[40:200] + b"x")
    rc, text = _run(["verify", "--needles", str(spec), "--engine", "python", str(clean.parent)], capsys)
    assert rc == 2 and "VERIFY FAILED" in text and "secret|tok|bin" in text


def _demo_capture(corpus: Path, stem: str) -> None:
    corpus.mkdir(parents=True, exist_ok=True)
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as t:
        info = tarfile.TarInfo("./ssh_lo.pcap")
        info.size = 4
        t.addfile(info, io.BytesIO(b"pcap"))
    files = {".lime": b"\x00" * 4000 + b"key quokkahost@x " + bytes(range(256)) * 8, ".isf.json": b"{}",
             ".meta.json": json.dumps({"dump_path": "a/b.lime"}).encode(), ".secrets.json": b"{}",
             ".secrets.tar.gz": gzip.compress(b"t", mtime=0), ".ps_at_dump.txt": b"PID\n",
             ".vol3_pslist.txt": b"P\n", ".traffic.tar": tar.getvalue()}
    for ext, data in files.items():
        (corpus / (stem + ext)).write_bytes(data)


@needs_xz
def test_a_demo_capture_ships_its_traffic_tar_and_a_lime_dry_run_matches_the_build(tmp_path, capsys):
    stem = pkg.DEMO_STEMS[1]
    corpus, out = tmp_path / "corpus", tmp_path / "out"
    _demo_capture(corpus, stem)
    res = pkg.build(corpus, out, [stem], "0", [WORD], ["/Users/someone"], "1.0", REPO / "CITATION.cff",
                    log=lambda *_a: None)
    assert (out / (stem + ".traffic.tar.xz")).is_file() and len(res["redactions"][stem]) == 1
    readme = (out / "README.md").read_text()
    assert "`.traffic.tar.xz` | demo captures only" in readme and "capture v2g" in readme
    assert "demo capture v2g" in readme
    rc, text = _run(["lime-dry-run", "--corpus", str(corpus), "--stem", stem, "--redact", WORD,
                     "--host-path", "/Users/someone", "--compare-record", str(out), "--sample-mib", "1"], capsys)
    assert rc == 0 and "differs" not in text and "absent" not in text and text.count("identical") == 8


@needs_xz
def test_a_leak_inside_the_traffic_tar_is_refused(tmp_path):
    stem = pkg.DEMO_STEMS[0]
    corpus = tmp_path / "corpus"
    _demo_capture(corpus, stem)
    (corpus / (stem + ".traffic.tar")).write_bytes(b"pcap " + WORD.encode())
    with pytest.raises(pkg.LeakError):
        pkg.build(corpus, tmp_path / "out", [stem], "0", [WORD], [], "1.0", REPO / "CITATION.cff",
                  log=lambda *_a: None)


def test_record_metadata_marks_demo_captures_and_is_unchanged_without_them():
    authors = [("Doe", "Jane", None)]
    assert pkg.record_metadata(authors, "1") == pkg.record_metadata(authors, "1", 6, pkg.PUBLISHED_STEMS)
    meta = pkg.record_metadata(authors, "1", 7, list(pkg.PUBLISHED_STEMS) + [pkg.DEMO_STEMS[0]])
    assert "Six full-memory LiME reference captures" in meta["description"]
    assert "One further capture (<code>%s</code>) is demo data only" % pkg.DEMO_STEMS[0] in meta["description"]
    assert meta["keywords"][-2:] == ["Wireshark", "pcap"]


def test_readme_of_reference_captures_has_no_demo_text():
    text = pkg.readme(list(pkg.PUBLISHED_STEMS), {}, {}, [("Doe", "Jane", None)])
    assert text.startswith("# MemDiver") and "Six full-memory captures (LiME)" in text
    assert ".traffic.tar.xz" not in text and "Demo:" not in text and "demo capture" not in text


@needs_xz
def test_an_extra_file_is_published_checksummed_and_leak_checked_inside_its_gzip(tmp_path, capsys):
    stem = pkg.DEMO_STEMS[0]
    corpus = tmp_path / "corpus"
    _demo_capture(corpus, stem)
    src = tmp_path / "demo"
    src.mkdir()
    (src / "notes.txt").write_text("usage\n")
    demo = tmp_path / pkg.DEMO_TARBALL
    rc, text = _run(["demo-tarball", "--src", str(src), "--out", str(demo)], capsys)
    assert rc == 0 and _sha(demo.read_bytes()) in text
    out = tmp_path / "out"
    pkg.build(corpus, out, [stem], "0", [WORD], [], "1.0", REPO / "CITATION.cff", log=lambda *_a: None,
              extras=[demo])
    line = "%s  %s\n" % (_sha(demo.read_bytes()), pkg.DEMO_TARBALL)
    assert line in (out / "SHA256SUMS").read_text() and line in (out / "SHA256SUMS.decompressed").read_text()
    assert "## Demo: SSH sessions in Wireshark" in (out / "README.md").read_text()
    (src / "notes.txt").write_text("see " + WORD + "\n")
    zt.deterministic_tar_gz(src, demo, "ssh_wireshark_demo")
    with pytest.raises(pkg.LeakError):
        pkg.build(corpus, tmp_path / "out2", [stem], "0", [WORD], [], "1.0", REPO / "CITATION.cff",
                  log=lambda *_a: None, extras=[demo])


def test_size_report_prints_one_line_per_dataset(tmp_path, capsys):
    (tmp_path / "ds").mkdir()
    (tmp_path / "ds" / "a").write_bytes(b"\x00" * 5000)
    rc, text = _run(["size-report", str(tmp_path / "ds"), "--sample-mib", "1"], capsys)
    assert rc == 0 and "1 file(s), raw 5000 B" in text


def test_the_flag_interface_still_runs_without_a_subcommand(tmp_path, capsys):
    rc, text = _run(["--check-only", str(tmp_path)], capsys)
    assert rc == 0 and "CHECK_ONLY CLEAN" in text


def test_cli_entry_point_dispatches_subcommands():
    proc = subprocess.run([sys.executable, str(TOOLS / "package_zenodo.py"), "verify", "-h"],
                          capture_output=True, text=True)
    assert proc.returncode == 0 and "--needles" in proc.stdout


# --------------------------------------------------------------------------- one-pass hashing / interval translation


def _bytewise_ranges(vas, translate, label, before, after):
    """The reference: translate every byte on its own and merge contiguous file offsets."""
    out, unmapped = [], 0
    for va in sorted(set(vas)):
        for b in range(va - before, va + after):
            fo = translate(b)
            if fo is None:
                unmapped += 1
            elif out and out[-1][1] == fo and out[-1][3] == va:
                out[-1][1] = fo + 1
            else:
                out.append([fo, fo + 1, label, va])
    return [tuple(x) for x in out], unmapped


def test_run_translation_matches_the_bytewise_reference_across_gaps_and_frames(tmp_path):
    tr = zp.memmap_translator(_memmap_csv(tmp_path, [(0x10000, 0x5000, 0x1000), (0x11000, 0x9000, 0x2000),
                                                     (0x14000, 0x6000, 0x800)]))
    vas = [0x10ff8, 0x12ff0, 0x13ff0, 0x14ff0, 0x15008, 0xff00]
    got = zp.protected_byte_ranges(vas, tr, "p", before=64, after=80)
    assert got == _bytewise_ranges(vas, tr, "p", 64, 80)
    assert got == zp.protected_byte_ranges(vas, lambda v: tr(v), "p", before=64, after=80)   # plain function


def test_interval_translator_span_reports_the_linear_run_and_the_gap():
    tr = zp.IntervalTranslator([(0x2000, 0x100, 0x500), (0x1000, 0x10, 0x0)])
    assert tr.span(0x1008) == (0x8, 8) and tr(0x1010) is None
    assert tr.span(0x1010) == (None, 0x2000 - 0x1010)
    assert tr.span(0x20ff) == (0x5ff, 1) and tr.span(0x2100) == (None, float("inf"))
    assert tr.span(0x10) == (None, 0x1000 - 0x10)


def test_memmap_translator_maps_a_partial_last_page_whole(tmp_path):
    tr = zp.memmap_translator(_memmap_csv(tmp_path, [(0x10000, 0x5000, 0x1800)]))
    assert tr(0x11fff) == 0x6fff and tr(0x12000) is None


def test_write_tar_returns_the_sha256_of_every_file_member(tmp_path):
    (tmp_path / "a").write_bytes(b"one")
    (tmp_path / "b").write_bytes(b"two")
    got = zt.write_tar(io.BytesIO(), tmp_path, ["b", "a"], extra={"SHA256SUMS": b"s"})
    assert got == {"a": _sha(b"one"), "b": _sha(b"two")}


def test_tar_file_and_copy_file_hash_what_they_write(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "f").write_bytes(b"payload")
    res = zt.tar_file(tmp_path / "t.tar", tmp_path / "src", ["f"])
    assert res == {"sha256": _sha((tmp_path / "t.tar").read_bytes()), "members": {"f": _sha(b"payload")}}
    assert zt.copy_file(tmp_path / "src" / "f", tmp_path / "c") == _sha(b"payload")
    assert (tmp_path / "c").read_bytes() == b"payload"


def test_deterministic_tar_gz_streams_the_same_bytes_as_a_whole_tar_compressed_at_once(tmp_path):
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "d" / "x").write_bytes(bytes(range(256)) * 4000)
    (src / "y").write_bytes(b"small")
    raw = io.BytesIO()
    zt.write_tar(raw, src, ["d/x", "y"], "demo/")
    ref = io.BytesIO()
    with gzip.GzipFile(fileobj=ref, mode="wb", compresslevel=9, mtime=0, filename="") as gz:
        gz.write(raw.getvalue())
    digest = zt.deterministic_tar_gz(src, tmp_path / "o.tar.gz", "demo")
    assert (tmp_path / "o.tar.gz").read_bytes() == ref.getvalue() and digest == _sha(ref.getvalue())


@needs_xz
def test_xz_tar_unit_and_xz_compress_hash_the_compressed_output_in_flight(tmp_path):
    (tmp_path / "f").write_bytes(b"x" * 5000)
    info = zt.xz_tar_unit(tmp_path, ["f"], tmp_path / "u.tar.xz", "0")
    assert info["sha256"] == _sha((tmp_path / "u.tar.xz").read_bytes())
    res = pkg.xz_compress(tmp_path / "f", tmp_path / "f.xz", "0", (), pkg.leak_pattern([], []))
    assert res["sha256_published"] == _sha((tmp_path / "f.xz").read_bytes())
    assert res["sha256_after"] == _sha(b"x" * 5000) and not (tmp_path / "f.xz.part").exists()


@needs_xz
def test_xz_pipe_removes_the_partial_output_when_the_producer_fails(tmp_path):
    def produce(stdin):
        stdin.write(b"partial")
        raise ValueError("boom")
    with pytest.raises(ValueError, match="boom"):
        pkg.xz_pipe(tmp_path / "o.xz", "0", produce, "o")
    assert not list(tmp_path.iterdir())


def test_read_sums_lines_keeps_binary_mode_and_dot_slash_names(tmp_path):
    (tmp_path / "S").write_text("%s  ./a b\n\n%s *c\n" % ("1" * 64, "2" * 64))
    assert pkg.read_sums_lines(tmp_path / "S") == [("1" * 64, "./a b"), ("2" * 64, "*c")]


def test_plural_and_zenodo_creators():
    assert [pkg.plural(n, "is", "are") for n in (1, 2)] == ["is", "are"]
    assert pkg.zenodo_creators([("F", "G", "https://orcid.org/0000-1"), ("X", "Y", None)]) == [
        {"name": "F, G", "orcid": "0000-1"}, {"name": "X, Y"}]


def test_record_metadata_places_extra_paragraphs_after_the_demo_paragraph():
    meta = pkg.record_metadata([("F", "G", None)], "1", 7, list(pkg.PUBLISHED_STEMS) + [pkg.DEMO_STEMS[0]],
                               extra_paragraphs="<p>EXTRA</p>")
    desc = meta["description"]
    assert desc.index("demo data only") < desc.index("<p>EXTRA</p>") < desc.index("<p>All secrets")
    assert desc.endswith(pkg.SECRETS_PARAGRAPH) and "LiME reference captures" in desc
