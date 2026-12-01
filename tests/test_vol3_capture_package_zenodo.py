"""tools/vol3_capture/package_zenodo.py: chunk-boundary leak check, protected ranges, --check-only.

Synthetic data only (no corpus, no network). The round trip with the fetcher lives in
tests/test_fetch_reference_corpus.py.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import re
import shutil
import struct
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("_package_zenodo_r39", REPO / "tools" / "vol3_capture" / "package_zenodo.py")
pkg = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = pkg
_spec.loader.exec_module(pkg)

WORD = "hushproj"                                   # synthetic withheld word
HOST = "/Users/someone/" + "d" * 80                 # a host path longer than the old 64-byte carry
needs_xz = pytest.mark.skipif(shutil.which("xz") is None, reason="xz not on PATH")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _redact(data: bytes, chunk: int, words=(WORD,), host_paths=(HOST,), protected=()):
    tokens = [t for w in words for t in pkg.variants(w)]
    sink = io.BytesIO()
    info = pkg.redact_stream(io.BytesIO(data), sink, tokens, pkg.leak_pattern(list(words), list(host_paths)),
                             chunk=chunk, protected=protected)
    return sink.getvalue(), info


# --------------------------------------------------------------------------- overlap


def test_max_match_len_covers_ascii_utf16_and_host_paths():
    assert pkg.max_match_len(pkg.leak_pattern([WORD], [])) == 2 * len(WORD) - 1      # w\0o\0...d
    assert pkg.max_match_len(pkg.leak_pattern([WORD], [HOST])) == len(HOST)
    assert pkg.max_match_len(pkg.leak_pattern([], [])) == 0


def test_overlap_keep_is_the_longest_needle_minus_one():
    pattern = pkg.leak_pattern([WORD], [HOST])
    assert pkg.overlap_keep(pkg.variants(WORD), pattern) == len(HOST) - 1
    assert pkg.overlap_keep(pkg.variants("w" * 70), pkg.leak_pattern(["w" * 70], [])) == 139
    assert pkg.overlap_keep((), pkg.leak_pattern([], [])) == 64                       # floor kept


@pytest.mark.parametrize("start", [0, 1, 30, 50, 99, 100, 101, 150])
def test_a_long_host_path_straddling_a_chunk_boundary_is_refused(start):
    data = b"Z" * start + HOST.encode() + b"Z" * 200
    with pytest.raises(pkg.LeakError, match="residue"):
        _redact(data, chunk=100)


def test_every_alignment_of_a_word_is_redacted_exactly_once():
    chunk = 37
    for start in range(0, 3 * chunk):
        for token in (WORD.encode(), WORD.upper().encode("utf-16-le")):
            data = b"A" * start + token + b"B" * 90
            out, info = _redact(data, chunk, host_paths=())
            assert info["redactions"] == [{"offset": start, "length": len(token)}], (start, token)
            assert len(out) == len(data) == info["size"]
            assert info["sha256_after"] == _sha(out) and info["sha256_before"] == _sha(data)
            assert out[:start] == data[:start] and out[start + len(token):] == data[start + len(token):]
            assert out[start:start + len(token)] == pkg.filler_for(token)


# --------------------------------------------------------------------------- protected ranges


def test_a_redaction_inside_a_protected_range_is_refused():
    data = b"A" * 500 + WORD.encode() + b"B" * 500
    with pytest.raises(pkg.LeakError, match="protected"):
        _redact(data, 128, host_paths=(), protected=[(400, 200)])
    with pytest.raises(pkg.LeakError, match="protected"):       # a one-byte overlap is enough
        _redact(data, 128, host_paths=(), protected=[(500 + len(WORD) - 1, 1)])
    _out, info = _redact(data, 128, host_paths=(), protected=[(0, 500), (500 + len(WORD), 10)])
    assert [r["offset"] for r in info["redactions"]] == [500]


def _lime(ranges) -> bytes:
    """A LiME image of ``[(phys_start, data bytes)]``."""
    out = b""
    for start, data in ranges:
        out += struct.pack("<IIQQ8x", pkg.LIME_MAGIC, 1, start, start + len(data) - 1) + data
    return out


def test_lime_ranges_and_phys_to_file(tmp_path):
    image = tmp_path / "x.lime"
    image.write_bytes(_lime([(0x1000, b"\x00" * 0x2000), (0x10000, b"\x11" * 0x1000)]))
    ranges = pkg.lime_ranges(image)
    assert ranges == [(0x1000, 0x2FFF, 32), (0x10000, 0x10FFF, 32 + 0x2000 + 32)]
    assert pkg.phys_to_file(ranges, 0x1000) == 32
    assert pkg.phys_to_file(ranges, 0x10010) == 32 + 0x2000 + 32 + 0x10
    assert pkg.phys_to_file(ranges, 0x5000) is None
    (tmp_path / "bad.lime").write_bytes(b"\x00" * 64)
    with pytest.raises(ValueError, match="LiME"):
        pkg.lime_ranges(tmp_path / "bad.lime")


def test_protected_ranges_map_sidecar_frames_to_file_pages(tmp_path):
    image = tmp_path / "x.lime"
    image.write_bytes(_lime([(0x1000, b"\x00" * 0x2000), (0x10000, b"\x11" * 0x1000)]))
    sidecar = {"siblings": [{"frames": [{"pfn": 0x10, "va": "0x1"}, {"pfn": 0x2}]},
                            {"frames": [{"pfn": 0x99}]}, {"group": "no frames"}]}
    assert pkg.sidecar_frames(sidecar) == [0x2, 0x10, 0x99]
    assert pkg.protected_ranges(sidecar, image) == [(32 + 0x1000, 4096), (32 + 0x2000 + 32, 4096)]
    assert pkg.protected_ranges({"keys": []}, tmp_path / "not-read.lime") == []


def _capture(root: Path, stem: str, image: bytes, sidecar: dict) -> None:
    root.mkdir(parents=True, exist_ok=True)
    files = {".lime": image, ".isf.json": b"{}", ".meta.json": b'{"dump_path": "x.lime"}',
             ".secrets.json": json.dumps(sidecar).encode(), ".secrets.tar.gz": gzip.compress(b"tar", mtime=0),
             ".ps_at_dump.txt": b"PID CMD\n"}
    for ext, data in files.items():
        (root / (stem + ext)).write_bytes(data)


def _build(corpus: Path, out: Path, stem: str):
    return pkg.build(corpus, out, [stem], "0", [WORD], ["/Users/someone"], "1.0", REPO / "CITATION.cff",
                     log=lambda *_a: None)


@needs_xz
def test_packager_refuses_to_redact_inside_a_secret_frame(tmp_path):
    page = bytearray(b"\x00" * 4096)
    page[100:100 + len(WORD)] = WORD.encode()
    image = _lime([(0x1000, bytes(page))])
    _capture(tmp_path / "c", "s", image, {"siblings": [{"frames": [{"pfn": 1}]}]})
    with pytest.raises(pkg.LeakError, match="protected"):
        _build(tmp_path / "c", tmp_path / "out", "s")
    assert not list((tmp_path / "out").glob("*.lime.xz"))


@needs_xz
def test_packager_redacts_outside_secret_frames(tmp_path):
    page = bytearray(b"\x00" * 4096)
    page[100:100 + len(WORD)] = WORD.encode()
    image = _lime([(0x1000, bytes(page)), (0x2000, b"\x22" * 4096)])
    _capture(tmp_path / "c", "s", image, {"siblings": [{"frames": [{"pfn": 2}]}]})   # the OTHER page
    res = _build(tmp_path / "c", tmp_path / "out", "s")
    assert res["redactions"]["s"] == [{"offset": 32 + 100, "length": len(WORD)}]


#: A ``patched_code[]`` sidecar shaped like capture v2d's (record + per-site pfn / page_cache_pfn).
PATCHED_CODE_SIDECAR = {"patched_code": [
    {"role": "hook", "pfn": 0x11, "page_cache_pfn": 0x12,
     "sites": {"patch_me": {"pfn": 0x11, "page_cache_pfn": 0x12},
               "bp_target": {"pfn": 0x13, "page_cache_pfn": 0x13}}},
    {"role": "int3", "pfn": 0x14, "page_cache_pfn": None,
     "sites": {"patch_me": {"pfn": 0x12}, "bp_target": {"page_cache_pfn": 0x15}}},
    {"role": "no pages", "sites": {}},
]}


def test_patched_code_pages_cover_records_and_sites_deduplicated_skipping_none():
    assert pkg.patched_code_pages(PATCHED_CODE_SIDECAR) == [0x11, 0x12, 0x13, 0x14, 0x15]
    assert pkg.patched_code_pages({"siblings": []}) == []
    assert pkg.patched_code_pages({"patched_code": None}) == []


def test_protected_pfns_union_sibling_frames_and_patched_code():
    sidecar = dict(PATCHED_CODE_SIDECAR, siblings=[{"frames": [{"pfn": 0x2}, {"pfn": 0x13}]}])
    assert pkg.protected_pfns(sidecar) == [0x2, 0x11, 0x12, 0x13, 0x14, 0x15]
    assert pkg.sidecar_frames(sidecar) == [0x2, 0x13]          # the sibling-only view is unchanged


def test_protected_ranges_map_patched_code_pages_to_file_pages(tmp_path):
    image = tmp_path / "x.lime"
    image.write_bytes(_lime([(0x11000, b"\x00" * 0x3000), (0x15000, b"\x11" * 0x1000)]))
    first, second = 32, 32 + 0x3000 + 32
    assert pkg.protected_ranges(PATCHED_CODE_SIDECAR, image) == [  # 0x14 is not captured
        (first, 4096), (first + 0x1000, 4096), (first + 0x2000, 4096), (second, 4096)]


@needs_xz
@pytest.mark.parametrize("record", [
    {"pfn": 1, "sites": {}},
    {"pfn": 9, "page_cache_pfn": 1, "sites": {}},
    {"pfn": 9, "sites": {"patch_me": {"pfn": 1}}},
    {"pfn": 9, "sites": {"bp_target": {"pfn": 9, "page_cache_pfn": 1}}},
], ids=["record-pfn", "record-page-cache-pfn", "site-pfn", "site-page-cache-pfn"])
def test_packager_refuses_to_redact_inside_a_patched_code_page(tmp_path, record):
    page = bytearray(b"\x00" * 4096)
    page[100:100 + len(WORD)] = WORD.encode()
    image = _lime([(0x1000, bytes(page)), (0x2000, b"\x22" * 4096)])
    _capture(tmp_path / "c", "s", image, {"patched_code": [record]})
    with pytest.raises(pkg.LeakError, match="protected"):
        _build(tmp_path / "c", tmp_path / "out", "s")
    assert not list((tmp_path / "out").glob("*.lime.xz"))


@needs_xz
def test_packager_redacts_outside_patched_code_pages(tmp_path):
    page = bytearray(b"\x00" * 4096)
    page[100:100 + len(WORD)] = WORD.encode()
    image = _lime([(0x1000, bytes(page)), (0x2000, b"\x22" * 4096)])
    _capture(tmp_path / "c", "s", image, {"patched_code": [
        {"pfn": 2, "page_cache_pfn": None, "sites": {"patch_me": {"pfn": 2, "page_cache_pfn": 2}}}]})
    res = _build(tmp_path / "c", tmp_path / "out", "s")
    assert res["redactions"]["s"] == [{"offset": 32 + 100, "length": len(WORD)}]


def test_published_stems_include_capture_v2d_with_its_note():
    v2d = "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic"
    assert v2d in pkg.PUBLISHED_STEMS
    assert len(set(pkg.PUBLISHED_STEMS)) == len(pkg.PUBLISHED_STEMS)
    assert "patched_code" in pkg.STEM_NOTES[v2d] and "AES-192-XTS" in pkg.STEM_NOTES[v2d]
    assert set(pkg.STEM_NOTES) == set(pkg.PUBLISHED_STEMS)
    assert pkg.record_metadata([("F", "G", None)], "1.0")["description"].startswith("<p>Six ")


def test_published_stems_end_with_capture_v2e_with_its_note():
    v2e = "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic"
    assert pkg.PUBLISHED_STEMS[-1] == v2e and len(pkg.PUBLISHED_STEMS) == 6
    assert "Serpent" in pkg.STEM_NOTES[v2e] and "cascade" in pkg.STEM_NOTES[v2e] and "C-DM6" not in pkg.STEM_NOTES[v2e]


def test_generated_record_text_carries_no_claim_ids():
    """Public record text names the evidence in plain words, never an internal claim ID (C-XXX)."""
    stems = list(pkg.PUBLISHED_STEMS) + list(pkg.DEMO_STEMS)
    sizes = {s + ".lime.xz": 1 for s in stems}
    sizes[pkg.DEMO_STEMS[0] + ".traffic.tar.xz"] = 1
    sizes[pkg.DEMO_TARBALL] = 1
    text = pkg.readme(stems, sizes, {}, [("F", "G", None)])
    text += json.dumps(pkg.record_metadata([("F", "G", None)], "1.0", len(stems), pkg.DEMO_STEMS))
    text += "".join(pkg.STEM_NOTES.values()) + "".join(pkg.DEMO_NOTES.values())
    assert not re.search(r"\bC-[A-Z]+[0-9]", text)
    assert "fetch_reference_corpus.py" in text and "fetch_contest_corpus" not in text


@needs_xz
def test_packager_leak_checks_inside_the_gzip(tmp_path):
    _capture(tmp_path / "c", "s", _lime([(0x1000, b"\x00" * 4096)]), {})
    (tmp_path / "c" / "s.secrets.tar.gz").write_bytes(gzip.compress(b"x /opt/" + WORD.encode() + b"/y"))
    with pytest.raises(pkg.LeakError, match="decompressed"):
        _build(tmp_path / "c", tmp_path / "out", "s")


# --------------------------------------------------------------------------- --check-only


@pytest.mark.parametrize("start", [0, 50, 90, 99, 130])
def test_scan_stream_sees_a_straddling_match_once(start):
    data = b"Z" * start + HOST.encode() + b"Z" * 300 + HOST.encode()
    res = pkg.scan_stream(io.BytesIO(data), pkg.leak_pattern([WORD], [HOST]), chunk=100)
    assert res["size"] == len(data)
    assert [off for off, _ in res["hits"]] == [start, start + len(HOST) + 300]


def _record(root: Path, leak: bytes = b"") -> Path:
    root.mkdir()
    (root / "a.lime.xz").write_bytes(lzma.compress(b"\x00" * 1000 + leak + b"\x01" * 1000))
    (root / "a.secrets.tar.gz").write_bytes(gzip.compress(b"tar body"))
    (root / "a.secrets.json").write_bytes(b'{"k": 1}')
    return root


def _snapshot(root: Path) -> dict:
    return {p.name: (p.stat().st_mtime_ns, _sha(p.read_bytes())) for p in root.iterdir()}


def test_check_only_reports_a_clean_record_and_writes_nothing(tmp_path, capsys):
    rec = _record(tmp_path / "rec")
    before = _snapshot(rec)
    assert pkg.check_only(rec, pkg.leak_pattern([WORD], [HOST]), log=lambda *_a: None) == {}
    assert pkg.main(["--check-only", str(rec), "--redact", WORD, "--host-path", HOST]) == 0
    assert "CHECK_ONLY CLEAN: 0 dirty file(s)" in capsys.readouterr().out
    assert _snapshot(rec) == before


def test_check_only_finds_a_leak_inside_an_xz_and_exits_2(tmp_path, capsys):
    rec = _record(tmp_path / "rec", leak=WORD.title().encode("utf-16-le"))
    dirty = pkg.check_only(rec, pkg.leak_pattern([WORD], []), log=lambda *_a: None)
    assert list(dirty) == ["a.lime.xz"] and dirty["a.lime.xz"][0][0] == "decompressed@1000"
    assert pkg.main(["--check-only", str(rec), "--redact", WORD, "--host-path", HOST]) == 2
    captured = capsys.readouterr()
    assert "CHECK_ONLY FAILED: 1 dirty file(s)" in captured.out and "LEAK a.lime.xz" in captured.err


def test_check_only_finds_a_host_path_inside_a_gzip(tmp_path):
    rec = _record(tmp_path / "rec")
    (rec / "a.secrets.tar.gz").write_bytes(gzip.compress(b"..." + HOST.encode() + b"..."))
    dirty = pkg.check_only(rec, pkg.leak_pattern([], [HOST]), log=lambda *_a: None)
    assert list(dirty) == ["a.secrets.tar.gz"]


def test_main_requires_out_without_check_only(tmp_path):
    with pytest.raises(SystemExit):
        pkg.main(["--corpus", str(tmp_path)])


# --------------------------------------------------------------------------- shared windowing


def test_overlapping_windows_emit_every_byte_once_and_carry_keep_bytes():
    data = bytes(range(256)) * 3
    emitted, windows = bytearray(), []
    for block, buf, base, emit, final in pkg.overlapping_windows(io.BytesIO(data), keep=10, chunk=100):
        assert bytes(buf) == data[base:base + len(buf)]
        windows.append((base, emit, final, len(block)))
        emitted += buf[:emit]
    assert bytes(emitted) == data
    assert windows[0] == (0, 90, False, 100)
    assert windows[1][0] == 90 and windows[-1][2] and windows[-1][3] == 0


def test_overlapping_windows_carry_sees_an_in_place_rewrite():
    seen = []
    for _block, buf, base, emit, final in pkg.overlapping_windows(io.BytesIO(b"a" * 20), keep=5, chunk=10):
        seen.append(bytes(buf))
        buf[:] = b"b" * len(buf)                         # same-length rewrite, like a redaction
    assert seen[1].startswith(b"bbbbb")                 # the carried 5 bytes are the rewritten ones


def test_overlapping_windows_of_an_empty_stream_is_one_final_window():
    assert [(bytes(b), base, emit, final) for _blk, b, base, emit, final
            in pkg.overlapping_windows(io.BytesIO(b""), keep=4)] == [(b"", 0, 0, True)]


def test_scan_hits_and_residue_errors_report_bytes_not_bytearray():
    res = pkg.scan_stream(io.BytesIO(b"xx" + HOST.encode()), pkg.leak_pattern([], [HOST]), chunk=7)
    assert type(res["hits"][0][1]) is bytes
    with pytest.raises(pkg.LeakError, match=r"\(b'/Users/someone/"):
        pkg.redact_stream(io.BytesIO(HOST.encode()), io.BytesIO(), [], pkg.leak_pattern([], [HOST]))


# --------------------------------------------------------------------------- --append


def _two_capture_record(tmp_path: Path):
    page = bytearray(b"\x00" * 4096)
    page[200:200 + len(WORD)] = WORD.encode()
    for stem in ("s1", "s2"):
        _capture(tmp_path / "c", stem, _lime([(0x1000, bytes(page))]), {})
    out = tmp_path / "out"
    pkg.build(tmp_path / "c", out, ["s1"], "0", [WORD], ["/Users/someone"], "1.0", REPO / "CITATION.cff",
              log=lambda *_a: None)
    return out


def _files(root: Path) -> dict:
    return {p.name: p.read_bytes() for p in root.iterdir()}


@needs_xz
def test_append_adds_one_capture_and_keeps_every_earlier_line_and_file(tmp_path):
    out = _two_capture_record(tmp_path)
    before = _files(out)
    res = pkg.build(tmp_path / "c", out, ["s2"], "0", [WORD], ["/Users/someone"], "1.0",
                    REPO / "CITATION.cff", log=lambda *_a: None, append=True)
    after = _files(out)
    for name, data in before.items():          # the earlier capture's files are untouched
        if name not in pkg.RECORD_TEXT + (pkg.SUMS, pkg.SUMS_DECOMPRESSED):
            assert after[name] == data, name
    for sums in (pkg.SUMS, pkg.SUMS_DECOMPRESSED):
        old = before[sums].decode().splitlines()
        new = after[sums].decode().splitlines()
        kept = [line for line in old if line.split("  ", 1)[1] not in pkg.RECORD_TEXT]
        assert [line for line in new[:len(old)] if line.split("  ", 1)[1] not in pkg.RECORD_TEXT] == kept
        assert all(line.split("  ", 1)[1].startswith("s2.") for line in new[len(old):])
        for line in new:                        # every listed digest is the file's (or its content's)
            digest, name = line.split("  ", 1)
            if sums == pkg.SUMS:
                assert digest == _sha(after[name]), name
    assert res["redactions"]["s2"] == [{"offset": 32 + 200, "length": len(WORD)}]
    assert res["redactions"]["s1"] == json.loads(after["s1.meta.json"])["redactions"]
    readme = after["README.md"].decode()
    assert readme.startswith("# ") and "Two full-memory captures" in readme
    assert "`s1`: 1 range(s)" in readme and "`s2`: 1 range(s)" in readme
    assert json.loads(after["zenodo_record.json"])["description"].startswith("<p>Two full-memory")
    assert pkg.check_only(out, pkg.leak_pattern([WORD], []), log=lambda *_a: None) == {}


@needs_xz
def test_append_refuses_a_capture_already_in_the_record_and_writes_nothing(tmp_path):
    out = _two_capture_record(tmp_path)
    before = _files(out)
    with pytest.raises(ValueError, match="already in the record"):
        pkg.build(tmp_path / "c", out, ["s1"], "0", [WORD], [], "1.0", REPO / "CITATION.cff",
                  log=lambda *_a: None, append=True)
    assert _files(out) == before


def test_append_needs_a_finished_record(tmp_path):
    with pytest.raises(FileNotFoundError, match="--append needs a finished record"):
        pkg.existing_record(tmp_path)


def test_ordered_stems_puts_the_published_ones_first_in_publication_order():
    late, early = pkg.PUBLISHED_STEMS[3], pkg.PUBLISHED_STEMS[0]
    assert pkg.ordered_stems(["zz", late, early, late]) == [early, late, "zz"]


def test_append_sums_keeps_old_lines_replaces_record_text_in_place_and_appends_sorted(tmp_path):
    previous = [("a" * 64, "README.md"), ("b" * 64, "x.lime.xz")]
    pkg.append_sums(tmp_path, "S", previous, {"README.md": "c" * 64, "z.meta.json": "d" * 64,
                                              "y.lime.xz": "e" * 64})
    assert (tmp_path / "S").read_text().splitlines() == [
        "c" * 64 + "  README.md", "b" * 64 + "  x.lime.xz", "e" * 64 + "  y.lime.xz", "d" * 64 + "  z.meta.json"]


def test_count_word_spells_small_counts():
    assert pkg.count_word(4) == "Four" and pkg.count_word(12) == "12"


def test_main_append_needs_a_stem(tmp_path):
    with pytest.raises(SystemExit):
        pkg.main(["--corpus", str(tmp_path), "--out", str(tmp_path), "--append"])
