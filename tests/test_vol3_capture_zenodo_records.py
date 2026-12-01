"""The two data records (layout B) built from synthetic parts: Linux (LiME + tree datasets) and Windows.

Everything is synthetic: an invented capture stem, a two-file wireguard-go run, an SSH session and a
tiny "Windows" directory. No real capture, key or host name is read.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import lzma
import shutil
import sys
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


pkg = _load("_package_zenodo_records", TOOLS / "package_zenodo.py")
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
zt = _load("zenodo_tree", TOOLS / "zenodo_tree.py")
zr = _load("zenodo_records", TOOLS / "zenodo_records.py")
zc = _load("zenodo_commands", TOOLS / "zenodo_commands.py")

needs_xz = pytest.mark.skipif(shutil.which("xz") is None, reason="xz not on PATH")
WORD = "wombatlab"                       # synthetic withheld word
STEM = "synthetic-x86-4level_1.0-generic"
NEVER = pkg.leak_pattern([], [])
DUMPS = ("ssh_session1_pid9212.DMP", "ssh_session2_pid796.DMP", "ssh_session3_pid6128.DMP",
         "ssh_session4_pid5996.DMP")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write(root: Path, files: dict) -> Path:
    for rel, data in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    return root


def _lime_part(tmp_path: Path) -> Path:
    corpus = _write(tmp_path / "corpus", {
        STEM + ".lime": b"\x00" * 4000 + b"note " + WORD.encode() + bytes(range(256)) * 8,
        STEM + ".isf.json": b'{"symbols": {}}',
        STEM + ".meta.json": json.dumps({"dump_path": "x/%s.lime" % STEM}).encode(),
        STEM + ".secrets.json": b'{"schema": "memdiver-secrets-gt/1"}',
        STEM + ".secrets.tar.gz": gzip.compress(b"fake tar", mtime=0),
        STEM + ".ps_at_dump.txt": b"PID CMD\n1 init\n",
    })
    out = tmp_path / "parts" / "lime"
    pkg.build(corpus, out, [STEM], "0", [WORD], ["/Users/someone"], "1.0", REPO / "CITATION.cff",
              log=lambda *_a: None)
    return out


def _tree_part(tmp_path: Path, name: str, profile: str, files: dict) -> Path:
    src = _write(tmp_path / ("src_" + name), files)
    out = tmp_path / "parts" / name
    zc.tree_build(src, out, name, zt.PROFILES[profile], "0")
    return out


def _windows_source(tmp_path: Path) -> Path:
    files = {name: b"MDMP" + bytes([i]) * 900 for i, name in enumerate(DUMPS)}
    files.update({"win10_x64.raw": b"\x00" * 9000 + b"page", "REDACTION.md": b"# Redaction record\n",
                  "symbols/windows/ntkrnlmp.pdb/ABC-1.json.xz": lzma.compress(b'{"symbols": {}}')})
    src = _write(tmp_path / "win_src", files)
    (src / "SHA256SUMS").write_text("".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(files.items())
                                            if n != "REDACTION.md"))
    return src


def _windows_part(tmp_path: Path) -> Path:
    out = tmp_path / "parts" / "win"
    zr.files_build(pkg, _windows_source(tmp_path), out, ["*.DMP", "*.raw"], ["REDACTION.md"],
                   [("symbols.tar", "symbols")], "0", NEVER, log=lambda *_a: None)
    return out


def linux_parts(tmp_path: Path) -> list:
    return [
        _lime_part(tmp_path),
        _tree_part(tmp_path, zr.WGGO, "wggo-lifecycle", {
            "run_20260808_125548/initiator/dumps/1_post_active.dump": b"\x01" * 500,
            "run_20260808_125548/initiator/dumps/1_post_active.dump.maps.txt": b"0 1000 2000 rw-p [anon]\n",
            "run_20260808_125548/initiator/keylogs/keylog_wireguard-go-initiator.txt": b"withheld\n"}),
        _tree_part(tmp_path, zr.SSH, "ssh-msl", {"S_libssh/gt.json": b'{"role": "client"}',
                                                 "S_libssh/S_libssh_client_pid15.small.msl": b"MSL" * 50}),
    ]


def _sums(path: Path) -> dict:
    return {n: d for d, n in pkg.read_sums_lines(path)}


# --------------------------------------------------------------------------- vocabulary


def test_banned_terms_catch_the_internal_vocabulary_but_not_plain_words():
    assert zr.banned_terms("the gate reads it; claim C-XOS2; never a proof input") == \
        ["C-XOS2", "claim", "gate", "proof input"]
    assert zr.banned_terms("a network gateway, the proof of a key, a validation check") == []


def test_record_text_with_a_banned_term_is_refused():
    with pytest.raises(zr.RecordError, match="gate"):
        zr.check_record_text(pkg, "README.md", b"read by the gate", NEVER)
    with pytest.raises(pkg.LeakError):
        zr.check_record_text(pkg, "README.md", b"see /Users/someone/x", pkg.leak_pattern([], ["/Users/someone"]))


def test_the_single_record_text_uses_no_internal_terms():
    stems = list(pkg.PUBLISHED_STEMS) + list(pkg.DEMO_STEMS)
    sizes = {s + ".lime.xz": 1 for s in stems}
    sizes.update({pkg.DEMO_STEMS[0] + ".traffic.tar.xz": 1, pkg.DEMO_TARBALL: 1})
    text = pkg.readme(stems, sizes, {}, [("F", "G", None)])
    text += json.dumps(pkg.record_metadata([("F", "G", None)], "1.0", len(stems), pkg.DEMO_STEMS))
    text += "".join(pkg.STEM_NOTES.values()) + "".join(pkg.DEMO_NOTES.values())
    assert zr.banned_terms(text) == []


# --------------------------------------------------------------------------- parts


@needs_xz
def test_files_part_compresses_copies_tars_and_checks_the_source_sums(tmp_path):
    part = _windows_part(tmp_path)
    names = sorted(p.name for p in part.iterdir())
    assert names == sorted(["REDACTION.md", "SHA256SUMS", "SHA256SUMS.decompressed", "symbols.tar",
                            "win10_x64.raw.xz"] + [d + ".xz" for d in DUMPS])
    src = tmp_path / "win_src"
    laid = _sums(part / "SHA256SUMS.decompressed")
    assert laid["win10_x64.raw"] == _sha((src / "win10_x64.raw").read_bytes())
    assert lzma.decompress((part / "win10_x64.raw.xz").read_bytes()) == (src / "win10_x64.raw").read_bytes()
    assert _sums(part / "SHA256SUMS")["symbols.tar"] == laid["symbols.tar"] == _sha((part / "symbols.tar").read_bytes())


@needs_xz
def test_files_part_refuses_a_file_that_differs_from_the_source_sums(tmp_path):
    src = _windows_source(tmp_path)
    (src / DUMPS[0]).write_bytes(b"MDMP changed")
    with pytest.raises(zr.RecordError, match=DUMPS[0]):
        zr.files_build(pkg, src, tmp_path / "out", ["*.DMP"], [], [], "0", NEVER, log=lambda *_a: None)


def test_files_part_refuses_a_tar_member_that_differs_and_leaves_no_tar(tmp_path):
    src = _windows_source(tmp_path)
    (src / "symbols/windows/ntkrnlmp.pdb/ABC-1.json.xz").write_bytes(b"changed")
    with pytest.raises(zr.RecordError, match="ABC-1"):
        zr.files_build(pkg, src, tmp_path / "out", [], [], [("symbols.tar", "symbols")], "0", NEVER,
                       log=lambda *_a: None)
    assert not (tmp_path / "out" / "symbols.tar").exists()


def test_source_sums_accept_binary_mode_and_dot_slash_names(tmp_path):
    (tmp_path / "SHA256SUMS").write_text("%s *./a/b\n%s  c\n" % ("1" * 64, "2" * 64))
    assert zr._source_sums(pkg, tmp_path) == {"a/b": "1" * 64, "c": "2" * 64}
    assert zr._source_sums(pkg, tmp_path / "absent") == {}


# --------------------------------------------------------------------------- the two records


@needs_xz
def test_two_record_build_cross_links_and_checksums_every_file(tmp_path):
    linux, windows = tmp_path / "zenodo_B1_linux", tmp_path / "zenodo_B2_windows"
    pattern = pkg.leak_pattern([WORD], ["/Users/someone"])
    res_l = zr.assemble(pkg, "linux", linux, linux_parts(tmp_path), "1.1", REPO / "CITATION.cff", pattern,
                        log=lambda *_a: None)
    res_w = zr.assemble(pkg, "windows", windows, [_windows_part(tmp_path)], "1.0", REPO / "CITATION.cff",
                        pattern, log=lambda *_a: None)
    assert res_l["stray"] == [] and res_w["stray"] == []
    for record, res in ((linux, res_l), (windows, res_w)):
        sums = _sums(record / "SHA256SUMS")
        assert set(sums) | {"SHA256SUMS", "SHA256SUMS.decompressed"} == {p.name for p in record.iterdir()}
        assert res["files"] == len(sums) + 2
        assert all(_sha((record / n).read_bytes()) == d for n, d in sums.items())
        for name in ("README.md", "zenodo_record.json"):
            assert zr.banned_terms((record / name).read_text()) == []
            assert WORD not in (record / name).read_text().lower()
    assert {zr.WGGO + ".run_20260808_125548.tar.xz", zr.SSH + ".S_libssh.tar.xz", STEM + ".lime.xz"} \
        <= set(_sums(linux / "SHA256SUMS"))
    assert zr.WGGO + ".run_20260808_125548.tar" in _sums(linux / "SHA256SUMS.decompressed")
    meta_l = json.loads((linux / "zenodo_record.json").read_text())
    meta_w = json.loads((windows / "zenodo_record.json").read_text())
    assert {"relation": "references", "identifier": zr.DOI_WINDOWS, "resource_type": "dataset",
            "scheme": "doi"} in meta_l["related_identifiers"]
    assert {"relation": "references", "identifier": zr.DOI_LINUX, "resource_type": "dataset",
            "scheme": "doi"} in meta_w["related_identifiers"]
    readme_l, readme_w = (linux / "README.md").read_text(), (windows / "README.md").read_text()
    assert zr.DOI_WINDOWS in readme_l and "## wireguard-go key-lifecycle runs" in readme_l
    assert "## SSH session slices" in readme_l and "CORPUS_RECORD=%s" % zr.DOI_LINUX in readme_l
    assert zr.DOI_LINUX in readme_w and "--windows-mirror" in readme_w and "symbols.tar" in readme_w


@needs_xz
def test_assemble_refuses_a_part_file_that_does_not_match_its_sums(tmp_path):
    part = _windows_part(tmp_path)
    (part / "REDACTION.md").write_bytes(b"edited after the part was built\n")
    with pytest.raises(zr.RecordError, match="REDACTION.md"):
        zr.assemble(pkg, "windows", tmp_path / "rec", [part], "1.0", REPO / "CITATION.cff", NEVER,
                    log=lambda *_a: None)


@needs_xz
def test_record_and_files_commands_run_from_the_cli(tmp_path, capsys):
    src = _windows_source(tmp_path)
    part, rec = tmp_path / "part", tmp_path / "rec"
    assert pkg.main(["files", "--source", str(src), "--out", str(part), "--xz", "*.DMP", "--xz", "*.raw",
                     "--copy", "REDACTION.md", "--tar", "symbols.tar=symbols", "--xz-preset", "0",
                     "--host-path", "/Users/someone"]) == 0
    assert pkg.main(["record", "--kind", "windows", "--out", str(rec), "--part", str(part),
                     "--host-path", "/Users/someone"]) == 0
    assert "record windows: 11 file(s)" in capsys.readouterr().out


def test_resolve_dois_keeps_the_placeholders_and_refuses_a_non_doi():
    assert zr.resolve_dois() == {"linux": zr.DOI_LINUX, "windows": zr.DOI_WINDOWS}
    assert zr.resolve_dois("10.5281/zenodo.24723019")["linux"] == "10.5281/zenodo.24723019"
    for bad in ("https://doi.org/10.5281/zenodo.1", "zenodo.1", "10.5281/ zenodo"):
        with pytest.raises(zr.RecordError, match="bare DOI"):
            zr.resolve_dois(windows=bad)


@needs_xz
def test_record_command_writes_the_given_dois(tmp_path):
    src = _windows_source(tmp_path)
    part, rec = tmp_path / "part", tmp_path / "rec"
    assert pkg.main(["files", "--source", str(src), "--out", str(part), "--xz", "*.DMP", "--xz", "*.raw",
                     "--copy", "REDACTION.md", "--tar", "symbols.tar=symbols", "--xz-preset", "0",
                     "--host-path", "/Users/someone"]) == 0
    assert pkg.main(["record", "--kind", "windows", "--out", str(rec), "--part", str(part),
                     "--host-path", "/Users/someone", "--doi-linux", "10.5281/zenodo.24723019",
                     "--doi-windows", "10.5281/zenodo.7"]) == 0
    readme, meta = (rec / "README.md").read_text(), json.loads((rec / "zenodo_record.json").read_text())
    assert "[10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019)" in readme
    assert "--windows-record 10.5281/zenodo.7 " in readme and "<ZENODO_DOI" not in readme
    assert {"relation": "references", "identifier": "10.5281/zenodo.24723019", "resource_type": "dataset",
            "scheme": "doi"} in meta["related_identifiers"]
    assert '<a href="https://doi.org/10.5281/zenodo.24723019">' in meta["description"]
    assert "byte-identical to the capture" in meta["description"] and "<ZENODO_DOI" not in json.dumps(meta)
    sums = _sums(rec / "SHA256SUMS")
    assert all(_sha((rec / n).read_bytes()) == d for n, d in sums.items())
