"""scripts/fetch_contest_corpus.py + tools/vol3_capture/package_zenodo.py on synthetic captures.

No test touches the network: ``urllib.request.urlopen`` is replaced by a guard that fails, and the
``--record`` path is driven through a fake opener that serves files from a local directory.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import shutil
import sys
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fetch = _load("_fetch_contest_corpus", REPO / "scripts" / "fetch_contest_corpus.py")
pkg = _load("_package_zenodo", REPO / "tools" / "vol3_capture" / "package_zenodo.py")

WORD = "hushproj"          # synthetic withheld word
STEM = "synthetic-x86-4level_1.0-generic"
PARTIAL = frozenset()       # synthetic records hold one invented stem, not the published three
needs_xz = pytest.mark.skipif(shutil.which("xz") is None, reason="xz not on PATH")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("network access in a unit test")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _capture(root: Path, stem: str = STEM, image: bytes = None, containers: bool = True) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    image = image if image is not None else (b"\x00" * 5000 + b"key " + WORD.encode() + b"@local" + bytes(range(256)) * 40)
    files = {
        ".lime": image,
        ".isf.json": b'{"symbols": {}}',
        ".meta.json": json.dumps({"dump_path": "experiments/x/%s.lime" % stem, "isf_path": "e/%s.isf.json" % stem,
                                  "dump_sha256": _sha(image), "notes": "n"}).encode(),
        ".secrets.json": b'{"schema": "memdiver-secrets-gt/1"}',
        ".secrets.tar.gz": gzip.compress(b"fake tar", mtime=0),
        ".ps_at_dump.txt": b"PID CMD\n1 init\n",
        ".vol3_pslist.txt": b"PID\n1\n",
    }
    if containers:
        files[".containers.tar"] = b"tar" * 1000
    for ext, data in files.items():
        (root / (stem + ext)).write_bytes(data)
    return files


def _package(corpus: Path, out: Path, words=(WORD,), host_paths=("/Users/someone",)) -> dict:
    return pkg.build(corpus, out, [STEM], "0", list(words), list(host_paths), "1.0", REPO / "CITATION.cff",
                     log=lambda *_a: None)


# --------------------------------------------------------------------------- fetch: checksums


def test_parse_sums_reads_sha256sum_format_and_rejects_paths():
    digest = "a" * 64
    assert fetch.parse_sums("%s  x.lime.xz\n%s *y.json\n" % (digest, digest)) == {"x.lime.xz": digest,
                                                                                 "y.json": digest}
    for bad in ("%s  ../x" % digest, "%s  sub/x" % digest, "nothex  x", ""):
        with pytest.raises(fetch.FetchError):
            fetch.parse_sums(bad)


def test_verify_reports_missing_and_mismatched_files(tmp_path):
    (tmp_path / "a").write_bytes(b"one")
    (tmp_path / "b").write_bytes(b"two")
    with pytest.raises(fetch.FetchError) as err:
        fetch.verify(tmp_path, {"a": _sha(b"one"), "b": _sha(b"TWO"), "c": _sha(b"")})
    assert "b: sha256 mismatch" in str(err.value) and "c: missing" in str(err.value)
    fetch.verify(tmp_path, {"a": _sha(b"one"), "b": _sha(b"two")})


def test_record_id_accepts_id_url_and_doi():
    assert fetch.record_id("1234567") == "1234567"
    assert fetch.record_id("https://zenodo.org/records/1234567") == "1234567"
    assert fetch.record_id("https://doi.org/10.5281/zenodo.1234567") == "1234567"
    for bad in ("", "not-a-record"):
        with pytest.raises(fetch.FetchError):
            fetch.record_id(bad)


def test_laid_out_name_strips_xz_only():
    assert fetch.laid_out_name("s.lime.xz") == "s.lime"
    assert fetch.laid_out_name("s.secrets.tar.gz") == "s.secrets.tar.gz"


# --------------------------------------------------------------------------- packager units


def test_redaction_variants_and_fillers_keep_length():
    tokens = pkg.variants(WORD)
    assert WORD.encode() in tokens and WORD.upper().encode("utf-16-le") in tokens
    for token in tokens:
        assert len(pkg.filler_for(token)) == len(token) and pkg.filler_for(token) != token


def test_redact_stream_catches_a_token_across_a_chunk_boundary():
    data = bytearray(b"A" * 300)
    data[60:68] = WORD.encode()                   # straddles the 64-byte chunk boundary
    data[200:216] = WORD.title().encode("utf-16-le")
    sink = io.BytesIO()
    pattern = pkg.leak_pattern([WORD], [])
    info = pkg.redact_stream(io.BytesIO(bytes(data)), sink, pkg.variants(WORD), pattern, chunk=64)
    out = sink.getvalue()
    assert len(out) == len(data) == info["size"]
    assert [r["offset"] for r in info["redactions"]] == [60, 200]
    assert not pattern.search(out)
    assert info["sha256_before"] == _sha(bytes(data)) and info["sha256_after"] == _sha(out)
    diff = [i for i in range(len(out)) if out[i] != data[i]]
    assert diff and all(60 <= i < 68 or 200 <= i < 216 for i in diff)


def test_sanitise_meta_reduces_paths_to_published_names():
    meta = pkg.sanitise_meta({"dump_path": "/Users/x/a/s.lime", "isf_path": "e/s.isf.json", "n": 1}, "s")
    assert (meta["dump_path"], meta["isf_path"], meta["n"], meta["vm_name"]) == ("s.lime", "s.isf.json", 1, "s")


def test_citation_authors_reads_the_repo_citation_file():
    authors = pkg.citation_authors(REPO / "CITATION.cff")
    assert authors and authors[0][:2] == ("Baier", "Daniel")
    meta = pkg.record_metadata(authors, "1.0")
    assert meta["license"] == "cc-by-4.0" and meta["creators"][0]["name"] == "Baier, Daniel"
    assert meta["related_identifiers"][0]["identifier"] == pkg.REPO_URL


@needs_xz
def test_packager_refuses_a_withheld_word_in_a_verbatim_file(tmp_path):
    _capture(tmp_path / "c")
    (tmp_path / "c" / (STEM + ".ps_at_dump.txt")).write_bytes(b"1 /opt/" + WORD.upper().encode() + b"/run\n")
    with pytest.raises(pkg.LeakError):
        _package(tmp_path / "c", tmp_path / "out")
    assert not list((tmp_path / "out").glob("*.xz"))       # refused before any compression


@needs_xz
def test_packager_refuses_a_host_path(tmp_path):
    _capture(tmp_path / "c")
    (tmp_path / "c" / (STEM + ".secrets.json")).write_bytes(b'{"p": "/Users/someone/x"}')
    with pytest.raises(pkg.LeakError):
        _package(tmp_path / "c", tmp_path / "out")


# --------------------------------------------------------------------------- round trip


@needs_xz
def test_package_then_fetch_round_trip(tmp_path, capsys):
    originals = _capture(tmp_path / "c")
    res = _package(tmp_path / "c", tmp_path / "rec")
    rec = tmp_path / "rec"
    assert {STEM + ".lime.xz", STEM + ".isf.json.xz", STEM + ".containers.tar.xz", "SHA256SUMS",
            "SHA256SUMS.decompressed", "README.md", "zenodo_record.json"} <= {p.name for p in rec.iterdir()}
    for path in rec.iterdir():
        assert WORD.encode() not in path.read_bytes().lower()
    assert len(res["redactions"][STEM]) == 1

    target = tmp_path / "corpus with space"
    assert fetch.main(["--mirror", str(rec), "--target", str(target), "--allow-partial"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert out[-1] == "export MEMDIVER_SECRETS_CORPUS='%s'" % target
    assert "capture ready: %s" % STEM in out

    for ext, data in originals.items():
        got = (target / (STEM + ext)).read_bytes()
        if ext == ".lime":
            [r] = res["redactions"][STEM]
            assert len(got) == len(data) and got[:r["offset"]] == data[:r["offset"]]
            assert got[r["offset"] + r["length"]:] == data[r["offset"] + r["length"]:]
        elif ext == ".meta.json":
            meta = json.loads(got)
            assert meta["dump_sha256"] == _sha((target / (STEM + ".lime")).read_bytes())
            assert meta["dump_sha256_as_acquired"] == _sha(originals[".lime"])
            assert meta["dump_path"] == STEM + ".lime"
        else:
            assert got == data, ext
    assert not (target / "README.md").exists() and not list(target.glob("*.xz"))

    # a re-run keeps the laid-out files (sha256 ok) instead of decompressing again
    logs = []
    fetch.fetch(target, mirror=rec, log=logs.append, required=PARTIAL)
    assert all(line.startswith(("kept", "SHA256SUMS")) for line in logs), logs


@needs_xz
def test_checksum_mismatch_is_refused_and_nothing_is_laid_out(tmp_path, capsys):
    _capture(tmp_path / "c")
    _package(tmp_path / "c", tmp_path / "rec")
    victim = tmp_path / "rec" / (STEM + ".secrets.json")
    victim.write_bytes(victim.read_bytes() + b" ")
    target = tmp_path / "t"
    assert fetch.main(["--mirror", str(tmp_path / "rec"), "--target", str(target), "--allow-partial"]) == 2
    assert "sha256 mismatch" in capsys.readouterr().err
    assert not target.exists() or not any(target.iterdir())


@needs_xz
def test_decompressed_content_mismatch_is_refused(tmp_path):
    _capture(tmp_path / "c")
    _package(tmp_path / "c", tmp_path / "rec")
    sums = tmp_path / "rec" / "SHA256SUMS.decompressed"
    sums.write_text(sums.read_text().replace(_sha(b'{"symbols": {}}'), "0" * 64))
    with pytest.raises(fetch.FetchError, match="after layout"):
        fetch.fetch(tmp_path / "t", mirror=tmp_path / "rec", log=lambda *_a: None, required=PARTIAL)
    assert not (tmp_path / "t" / (STEM + ".isf.json")).exists()


def test_mirror_without_sums_and_incomplete_capture_are_refused(tmp_path):
    with pytest.raises(fetch.FetchError, match="SHA256SUMS"):
        fetch.fetch(tmp_path / "t", mirror=tmp_path)
    (tmp_path / "x.secrets.json").write_bytes(b"{}")
    (tmp_path / "SHA256SUMS").write_text("%s  x.secrets.json\n" % _sha(b"{}"))
    with pytest.raises(fetch.FetchError, match="no complete capture"):
        fetch.fetch(tmp_path / "t", mirror=tmp_path, log=lambda *_a: None, required=PARTIAL)


def test_exactly_one_source_is_required(tmp_path):
    with pytest.raises(fetch.FetchError):
        fetch.fetch(tmp_path, record=None, mirror=None)
    with pytest.raises(fetch.FetchError):
        fetch.fetch(tmp_path, record="1", mirror=tmp_path)


@needs_xz
def test_record_download_through_a_fake_zenodo(tmp_path, capsys):
    _capture(tmp_path / "c")
    _package(tmp_path / "c", tmp_path / "rec")
    served = {p.name: p for p in (tmp_path / "rec").iterdir()}
    api = {"files": [{"key": n, "links": {"self": "https://zenodo.invalid/f/" + n}} for n in served]}
    asked = []

    def opener(url):
        asked.append(url)
        if url == fetch.ZENODO_API + "4242":
            return io.BytesIO(json.dumps(api).encode())
        return io.BytesIO(served[url.rsplit("/", 1)[-1]].read_bytes())

    stems = fetch.fetch(tmp_path / "t", record="https://zenodo.org/records/4242", opener=opener,
                        log=lambda *_a: None, required=PARTIAL)
    assert stems == [STEM] and asked[0] == fetch.ZENODO_API + "4242"
    assert (tmp_path / "t" / (STEM + ".lime")).is_file()


def test_record_download_rejects_a_path_like_file_name(tmp_path):
    with pytest.raises(fetch.FetchError):
        fetch.download({"../evil": "https://zenodo.invalid/x"}, tmp_path, opener=lambda u: io.BytesIO(b""))


def test_default_opener_refuses_non_https_urls():
    for url in ("file:///etc/passwd", "http://zenodo.org/api/records/1", "ftp://x/y"):
        with pytest.raises(fetch.FetchError, match="non-https"):
            fetch._open(url)


# --------------------------------------------------------------------------- R3-1 / R3-7


def _mirror(root: Path, files: dict) -> Path:
    """A record directory of ``{name: bytes}`` plus its SHA256SUMS."""
    root.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (root / name).write_bytes(data)
    (root / "SHA256SUMS").write_text("".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(files.items())))
    return root


def _published_record(drop=()) -> dict:
    """Every file of the published record (tiny synthetic contents), minus ``drop``."""
    files = {name: b"x:" + name.encode() for name in fetch.REQUIRED_FILES}
    return {n: d for n, d in files.items() if n not in drop}


def test_required_files_name_every_published_stem_and_the_v2b_containers():
    for stem in fetch.PUBLISHED_STEMS:
        for ext in (".lime", ".isf.json", ".secrets.json", ".secrets.tar.gz", ".ps_at_dump.txt"):
            assert stem + ext in fetch.REQUIRED_FILES
    assert "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.containers.tar" in fetch.REQUIRED_FILES
    assert len(fetch.REQUIRED_FILES) == 6 * 5 + 1


V2C = "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"


def test_the_v2c_capture_is_required_but_its_containers_are_not():
    assert V2C in fetch.PUBLISHED_STEMS
    assert {V2C + ext for ext in fetch.PER_STEM_REQUIRED} <= fetch.REQUIRED_FILES
    assert V2C + ".containers.tar" not in fetch.REQUIRED_FILES


V2D = "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic"


def test_the_v2d_capture_is_required_without_containers():
    assert V2D in fetch.PUBLISHED_STEMS
    assert {V2D + ext for ext in fetch.PER_STEM_REQUIRED} <= fetch.REQUIRED_FILES
    assert V2D + ".containers.tar" not in fetch.REQUIRED_FILES


def test_a_four_capture_record_without_v2d_is_refused_naming_the_v2d_files(tmp_path, capsys):
    rec = _mirror(tmp_path / "rec", _published_record(drop={n for n in fetch.REQUIRED_FILES
                                                           if n.startswith(V2D + ".")}))
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t")]) == 2
    err = capsys.readouterr().err
    assert all(V2D + ext in err for ext in fetch.PER_STEM_REQUIRED)
    assert not (tmp_path / "t").exists() or not list((tmp_path / "t").iterdir())


V2E = "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic"


def test_the_v2e_capture_is_required_without_containers():
    assert fetch.PUBLISHED_STEMS[-1] == V2E and len(fetch.PUBLISHED_STEMS) == 6
    assert {V2E + ext for ext in fetch.PER_STEM_REQUIRED} <= fetch.REQUIRED_FILES
    assert V2E + ".containers.tar" not in fetch.REQUIRED_FILES


def test_a_five_capture_record_without_v2e_is_refused_naming_the_v2e_files(tmp_path, capsys):
    rec = _mirror(tmp_path / "rec", _published_record(drop={n for n in fetch.REQUIRED_FILES
                                                           if n.startswith(V2E + ".")}))
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t")]) == 2
    err = capsys.readouterr().err
    assert all(V2E + ext in err for ext in fetch.PER_STEM_REQUIRED)


def test_the_fetch_and_the_packager_publish_the_same_stems():
    assert pkg.PUBLISHED_STEMS == fetch.PUBLISHED_STEMS


def test_a_three_capture_record_without_v2c_is_refused_naming_the_v2c_files(tmp_path, capsys):
    rec = _mirror(tmp_path / "rec", _published_record(drop={n for n in fetch.REQUIRED_FILES
                                                           if n.startswith(V2C + ".")}))
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t")]) == 2
    err = capsys.readouterr().err
    assert all(V2C + ext in err for ext in fetch.PER_STEM_REQUIRED)
    assert not (tmp_path / "t").exists() or not list((tmp_path / "t").iterdir())


def test_missing_required_lists_what_this_run_did_not_lay_out():
    assert fetch.missing_required(["a", "b"], {"a", "b", "c"}) == ["c"]
    assert fetch.missing_required(["a"], frozenset()) == []


def test_a_partial_record_with_one_stem_exits_2_and_names_what_is_missing(tmp_path, capsys):
    one = fetch.PUBLISHED_STEMS[0]
    files = {n: d for n, d in _published_record().items() if n.startswith(one + ".")}
    rec = _mirror(tmp_path / "rec", files)
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t")]) == 2
    err = capsys.readouterr().err
    assert "incomplete" in err
    assert fetch.PUBLISHED_STEMS[1] + ".lime" in err and fetch.PUBLISHED_STEMS[2] + ".containers.tar" in err
    assert one + ".lime" not in err


def test_a_record_missing_only_the_v2b_containers_is_refused(tmp_path):
    v2b = fetch.PUBLISHED_STEMS[2]
    rec = _mirror(tmp_path / "rec", _published_record(drop={v2b + ".containers.tar"}))
    with pytest.raises(fetch.FetchError, match=r"containers\.tar"):
        fetch.fetch(tmp_path / "t", mirror=rec, log=lambda *_a: None)


def test_the_complete_published_record_is_accepted(tmp_path, capsys):
    rec = _mirror(tmp_path / "rec", _published_record())
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t")]) == 0
    out = capsys.readouterr().out
    assert all("capture ready: %s" % stem in out for stem in fetch.PUBLISHED_STEMS)


def test_allow_partial_accepts_one_complete_stem(tmp_path):
    one = fetch.PUBLISHED_STEMS[0]
    rec = _mirror(tmp_path / "rec", {n: d for n, d in _published_record().items() if n.startswith(one + ".")})
    assert fetch.main(["--mirror", str(rec), "--target", str(tmp_path / "t"), "--allow-partial"]) == 0


def test_stems_ready_ignores_stale_files_this_run_did_not_lay_out(tmp_path):
    for name in ("a.lime", "a.isf.json", "a.secrets.json", "stale.lime", "stale.isf.json",
                 "stale.secrets.json"):
        (tmp_path / name).write_bytes(b"x")
    # 'stale.*' exist in the target (an earlier run) but were not laid out now
    assert fetch.stems_ready(tmp_path, ["a.lime", "a.isf.json", "a.secrets.json", "stale.lime"]) == ["a"]


def test_a_stale_secrets_file_in_the_target_does_not_complete_a_capture(tmp_path):
    rec = _mirror(tmp_path / "rec", {"other.lime": b"L", "other.isf.json": b"{}"})
    target = tmp_path / "t"
    target.mkdir()
    (target / "other.secrets.json").write_text('{"stale": true}')
    with pytest.raises(fetch.FetchError, match="no complete capture"):
        fetch.fetch(target, mirror=rec, log=lambda *_a: None, required=PARTIAL)


def _fake_zenodo(served: dict, calls: list):
    api = {"files": [{"key": n, "links": {"self": "https://zenodo.invalid/f/" + n}} for n in served]}

    def opener(url):
        calls.append(url)
        if url.startswith(fetch.ZENODO_API):
            return io.BytesIO(json.dumps(api).encode())
        return io.BytesIO(served[url.rsplit("/", 1)[-1]])
    return opener


def test_a_truncated_file_in_download_is_fetched_again_once(tmp_path):
    rec = _published_record()
    served = dict(rec, SHA256SUMS="".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())).encode())
    victim = fetch.PUBLISHED_STEMS[1] + ".lime"
    download = tmp_path / "t" / "_download"
    download.mkdir(parents=True)
    (download / victim).write_bytes(b"trunc")             # left by an interrupted earlier run
    calls = []
    stems = fetch.fetch(tmp_path / "t", record="4242", opener=_fake_zenodo(served, calls), log=lambda *_a: None)
    assert stems == sorted(fetch.PUBLISHED_STEMS)
    assert calls.count("https://zenodo.invalid/f/" + victim) == 1
    assert (download / victim).read_bytes() == rec[victim]


def test_a_file_that_is_still_wrong_after_one_retry_fails(tmp_path):
    rec = _published_record()
    victim = fetch.PUBLISHED_STEMS[0] + ".secrets.json"
    sums = "".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items()))
    served = dict(rec, SHA256SUMS=sums.encode())
    served[victim] = b"corrupt on the server too"
    calls = []
    with pytest.raises(fetch.FetchError, match="sha256 mismatch"):
        fetch.fetch(tmp_path / "t", record="4242", opener=_fake_zenodo(served, calls), log=lambda *_a: None)
    assert calls.count("https://zenodo.invalid/f/" + victim) == 2       # first download + one retry
    assert not (tmp_path / "t" / (fetch.PUBLISHED_STEMS[0] + ".lime")).exists()


def test_a_stale_checksum_list_in_download_is_replaced(tmp_path):
    rec = _published_record()
    served = dict(rec, SHA256SUMS="".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())).encode())
    download = tmp_path / "t" / "_download"
    download.mkdir(parents=True)
    (download / "SHA256SUMS").write_text("%s  %s\n" % ("0" * 64, fetch.PUBLISHED_STEMS[0] + ".lime"))
    fetch.fetch(tmp_path / "t", record="4242", opener=_fake_zenodo(served, []), log=lambda *_a: None)
    assert (download / "SHA256SUMS").read_bytes() == served["SHA256SUMS"]


def test_an_incomplete_record_is_refused_before_any_data_file_is_downloaded(tmp_path):
    rec = _published_record(drop={fetch.PUBLISHED_STEMS[1] + ".lime"})
    served = dict(rec, SHA256SUMS="".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())).encode())
    calls = []
    with pytest.raises(fetch.FetchError, match="incomplete"):
        fetch.fetch(tmp_path / "t", record="4242", opener=_fake_zenodo(served, calls), log=lambda *_a: None)
    assert [c for c in calls if not c.startswith(fetch.ZENODO_API)] == []
    assert not (tmp_path / "t" / "_download").exists()


def test_an_incomplete_mirror_is_refused_before_hashing_or_decompressing(tmp_path, monkeypatch):
    rec = _mirror(tmp_path / "rec", _published_record(drop={fetch.PUBLISHED_STEMS[2] + ".containers.tar"}))
    hashed = []
    monkeypatch.setattr(fetch, "sha256_file", lambda path: hashed.append(path) or "0" * 64)
    with pytest.raises(fetch.FetchError, match=r"incomplete.*\n.*containers\.tar"):
        fetch.fetch(tmp_path / "t", mirror=rec, log=lambda *_a: None)
    assert hashed == []
    assert not (tmp_path / "t").exists()


def test_refuse_incomplete_counts_an_xz_name_as_its_decompressed_name():
    fetch.refuse_incomplete(["a.lime.xz", "SHA256SUMS"], {"a.lime"})
    with pytest.raises(fetch.FetchError, match="b.lime"):
        fetch.refuse_incomplete(["a.lime.xz"], {"a.lime", "b.lime"})


def _counting_sha(monkeypatch):
    counts = {}
    real = fetch.sha256_file

    def counting(path):
        counts[path.name] = counts.get(path.name, 0) + 1
        return real(path)
    monkeypatch.setattr(fetch, "sha256_file", counting)
    return counts


def test_download_verified_hashes_each_file_once_when_nothing_needs_a_retry(tmp_path, monkeypatch):
    rec = _published_record()
    served = dict(rec, SHA256SUMS="".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())).encode())
    files = {n: "https://zenodo.invalid/f/" + n for n in served}
    counts = _counting_sha(monkeypatch)
    fetch.download_verified(files, tmp_path / "d", _fake_zenodo(served, []), log=lambda *_a: None)
    assert counts == {n: 1 for n in rec}


def test_download_verified_rehashes_only_the_retried_file(tmp_path, monkeypatch):
    rec = _published_record()
    served = dict(rec, SHA256SUMS="".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())).encode())
    victim = fetch.PUBLISHED_STEMS[0] + ".isf.json"
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / victim).write_bytes(b"trunc")
    files = {n: "https://zenodo.invalid/f/" + n for n in served}
    counts = _counting_sha(monkeypatch)
    fetch.download_verified(files, tmp_path / "d", _fake_zenodo(served, []), log=lambda *_a: None)
    assert counts.pop(victim) == 2
    assert counts == {n: 1 for n in rec if n != victim}


def test_a_listed_file_absent_from_the_record_is_still_reported_after_a_retry(tmp_path):
    rec = _published_record()
    sums = "".join("%s  %s\n" % (_sha(d), n) for n, d in sorted(rec.items())) + "%s  ghost.bin\n" % ("1" * 64)
    served = dict(rec, SHA256SUMS=sums.encode())
    victim = fetch.PUBLISHED_STEMS[0] + ".lime"
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / victim).write_bytes(b"trunc")
    files = {n: "https://zenodo.invalid/f/" + n for n in served}
    with pytest.raises(fetch.FetchError, match="ghost.bin: missing"):
        fetch.download_verified(files, tmp_path / "d", _fake_zenodo(served, []), log=lambda *_a: None)
