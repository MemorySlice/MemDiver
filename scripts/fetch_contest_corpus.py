#!/usr/bin/env python3
"""Download and verify the public corpus for make validate.

Give either a Zenodo ``--record`` or a local ``--mirror``. Verify
the source checksums before laying out the files. Decompress
XZ inputs and verify the decompressed checksums when available.

The current run must supply every required output. A file
left by an earlier run counts only if this run verifies it.
Use ``--allow-partial`` when the source contains at least one
complete capture but omits other required files. After success,
the last line sets ``MEMDIVER_SECRETS_CORPUS`` to the target path.
"""

import argparse
import hashlib
import json
import lzma
import re
import shlex
import shutil
import sys
import urllib.request
from pathlib import Path

SUMS = "SHA256SUMS"
SUMS_DECOMPRESSED = "SHA256SUMS.decompressed"
RECORD_ONLY = {SUMS, SUMS_DECOMPRESSED, "README.md", "zenodo_record.json"}
GATE_REQUIRED = (".lime", ".isf.json", ".secrets.json")
PUBLISHED_STEMS = (
    "ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-la57_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic",
)
# per capture: the gate files + the guest artefacts (C-KR1) + ps at dump time
PER_STEM_REQUIRED = GATE_REQUIRED + (".secrets.tar.gz", ".ps_at_dump.txt")
# v2b only: the encrypted containers of the mount proof (C-MOUNT1; published as .containers.tar.xz)
V2B_REQUIRED = (".containers.tar",)
# v2c (LA57, + lineage_cases[] for C-SIB2) is required like the others; its containers are
# published too but no claim reads them, so they stay optional for a fetch.
# v2d (4-level, + patched_code[] and the AES-192-XTS dm-crypt volumes) is required like the
# others; it has no containers.
# v2e (4-level, + Serpent/Twofish volumes and a VeraCrypt cascade for C-DM6) likewise.
REQUIRED_FILES = frozenset(
    [stem + ext for stem in PUBLISHED_STEMS for ext in PER_STEM_REQUIRED]
    + [PUBLISHED_STEMS[2] + ext for ext in V2B_REQUIRED])
ZENODO_API = "https://zenodo.org/api/records/"
CHUNK = 16 << 20
USER_AGENT = "memdiver-fetch-contest-corpus"


class FetchError(RuntimeError):
    """The corpus could not be fetched or failed verification."""


# --------------------------------------------------------------------------- checksums


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def parse_sums(text: str) -> dict:
    """Read a checksum list as filenames mapped to lowercase SHA-256 values.

    Raise :class:`FetchError` for empty lists, malformed entries or names
    that refer to paths outside the flat file list.
    """
    sums = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-fA-F]{64}) [ *](.+)$", line)
        if not m or "/" in m.group(2) or "\\" in m.group(2) or m.group(2) in (".", ".."):
            raise FetchError("%s line %d is malformed or names a path: %r" % (SUMS, number, line))
        sums[m.group(2)] = m.group(1).lower()
    if not sums:
        raise FetchError("%s is empty" % SUMS)
    return sums


def bad_files(source: Path, sums: dict) -> dict:
    """``{name: "missing" | "sha256 mismatch"}`` of every listed file that does not verify."""
    bad = {}
    for name, digest in sorted(sums.items()):
        path = source / name
        if not path.is_file():
            bad[name] = "missing"
        elif sha256_file(path) != digest:
            bad[name] = "sha256 mismatch"
    return bad


def verify(source: Path, sums: dict) -> None:
    """Every listed file exists in ``source`` with the listed sha256; else FetchError (all reported)."""
    raise_if_bad(bad_files(source, sums))


def raise_if_bad(bad: dict) -> None:
    """FetchError listing every ``{name: reason}`` of ``bad`` (no-op when empty)."""
    if bad:
        raise FetchError("checksum verification failed, nothing laid out:\n  "
                         + "\n  ".join("%s: %s" % item for item in sorted(bad.items())))


# --------------------------------------------------------------------------- download


def record_id(record: str) -> str:
    """The numeric Zenodo record id of an id, a record URL or a ``10.5281/zenodo.<id>`` DOI."""
    if not record.strip():
        raise FetchError("no Zenodo record given: pass --record (CORPUS_RECORD=) or --mirror (CORPUS_MIRROR=)")
    m = re.search(r"(?:zenodo\.|records?/)(\d+)", record) or re.fullmatch(r"\s*(\d+)\s*", record)
    if not m:
        raise FetchError("cannot read a Zenodo record id from %r" % record)
    return m.group(1)


def _open(url: str):
    if not url.startswith("https://"):
        raise FetchError("refusing a non-https URL: %r" % url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    # https only (checked above)
    return urllib.request.urlopen(request, timeout=120)  # nosec B310


def record_files(record: str, opener=_open) -> dict:
    """``{file name: download URL}`` from the Zenodo records API."""
    with opener(ZENODO_API + record_id(record)) as resp:
        meta = json.load(resp)
    files = {}
    for entry in meta.get("files", []):
        name = entry.get("key") or entry.get("filename")
        link = (entry.get("links") or {}).get("self") or (entry.get("links") or {}).get("download")
        if name and link:
            files[name] = link
    if SUMS not in files:
        raise FetchError("record %s has no %s" % (record, SUMS))
    return files


def download(files: dict, dest: Path, opener=_open, log=print) -> None:
    """Download each file into ``dest`` (atomic rename; files already present are re-verified later).

    The checksum lists are always downloaded again: a stale list left by an earlier run must
    never become the reference the data files are verified against.
    """
    dest.mkdir(parents=True, exist_ok=True)
    for name, url in sorted(files.items()):
        if "/" in name or "\\" in name or name in (".", ".."):
            raise FetchError("record file name %r is not a plain name" % name)
        target = dest / name
        if target.is_file() and name not in (SUMS, SUMS_DECOMPRESSED):
            continue
        log("downloading %s ..." % name)
        part = target.with_name(name + ".part")
        with opener(url) as resp, open(part, "wb") as out:
            shutil.copyfileobj(resp, out, CHUNK)
        part.replace(target)


# --------------------------------------------------------------------------- layout


def laid_out_name(name: str) -> str:
    return name[:-3] if name.endswith(".xz") else name


def _write_atomic(target: Path, reader) -> str:
    part = target.with_name(target.name + ".part")
    h = hashlib.sha256()
    try:
        with open(part, "wb") as out:
            for block in iter(lambda: reader.read(CHUNK), b""):
                h.update(block)
                out.write(block)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    part.replace(target)
    return h.hexdigest()


def lay_out(source: Path, target: Path, sums: dict, expected: dict, log=print) -> list:
    """Decompress or copy data files into the target directory.

    Use supplied output checksums to verify decompressed files. Return the
    names of files written and files kept after checksum verification.
    """
    target.mkdir(parents=True, exist_ok=True)
    done = []
    for name in sorted(n for n in sums if n not in RECORD_ONLY):
        out_name = laid_out_name(name)
        dst = target / out_name
        want = expected.get(out_name) or (None if name.endswith(".xz") else sums[name])
        if dst.is_file() and want and sha256_file(dst) == want:
            log("kept      %s (sha256 ok)" % out_name)
            done.append(out_name)
            continue
        log(("decompress" if name.endswith(".xz") else "copy      ") + " %s" % out_name)
        opener = lzma.open if name.endswith(".xz") else open
        with opener(source / name, "rb") as reader:
            got = _write_atomic(dst, reader)
        if want and got != want:
            dst.unlink()
            raise FetchError("%s: sha256 after layout %s != expected %s" % (out_name, got, want))
        done.append(out_name)
    return done


def stems_ready(target: Path, names) -> list:
    """List the capture stems with every required file verified in this run."""
    laid_out = set(names)
    stems = {n[:-len(".lime")] for n in laid_out if n.endswith(".lime")}
    return sorted(s for s in stems
                  if all(s + ext in laid_out and (target / (s + ext)).is_file() for ext in GATE_REQUIRED))


def download_verified(files: dict, source: Path, opener=_open, log=print) -> dict:
    """Verify the downloaded record and retry files that fail their checksums once."""
    download(files, source, opener, log)
    sums = parse_sums((source / SUMS).read_text())
    bad = bad_files(source, sums)
    retry = {name: files[name] for name in bad if name in files}
    if retry:
        log("re-downloading %d file(s) that failed %s: %s" % (len(retry), SUMS, ", ".join(sorted(retry))))
        for name in retry:
            (source / name).unlink(missing_ok=True)
        download(retry, source, opener, log)
        bad = {name: why for name, why in bad.items() if name not in retry}
        bad.update(bad_files(source, {name: sums[name] for name in retry}))
    raise_if_bad(bad)
    return sums


def missing_required(names, required) -> list:
    """Required laid-out names this run did not lay out and verify."""
    return sorted(set(required) - set(names))


def refuse_incomplete(record_names, required) -> None:
    """FetchError naming every required file the record cannot lay out (checked BEFORE any work).

    ``record_names`` are the record's file names (``SHA256SUMS`` entries or the Zenodo file
    list); ``.xz`` names count as their decompressed name.
    """
    missing = missing_required([laid_out_name(n) for n in record_names if n not in RECORD_ONLY], required)
    if missing:
        raise FetchError("the record is incomplete: %d required file(s) missing "
                         "(pass --allow-partial for a partial record):\n  %s" % (len(missing), "\n  ".join(missing)))


def fetch(target: Path, record: str = None, mirror: Path = None, opener=_open, log=print,
          required=REQUIRED_FILES) -> list:
    """Fetch a record or read a mirror, verify its files and copy them to the target.

    Require the current run to supply every required output and at least
    one complete capture. Return the stems of complete captures.
    """
    if (record is None) == (mirror is None):
        raise FetchError("give exactly one of --record or --mirror")
    if mirror is not None:
        source = Path(mirror)
        if not (source / SUMS).is_file():
            raise FetchError("mirror %s has no %s" % (source, SUMS))
        sums = parse_sums((source / SUMS).read_text())
        refuse_incomplete(sums, required)
        verify(source, sums)
    else:
        source = target / "_download"
        files = record_files(record, opener)
        refuse_incomplete(files, required)
        sums = download_verified(files, source, opener, log)
    log("%s: %d files verified" % (SUMS, len(sums)))
    expected = parse_sums((source / SUMS_DECOMPRESSED).read_text()) \
        if (source / SUMS_DECOMPRESSED).is_file() else {}
    names = lay_out(source, target, sums, expected, log)
    missing = missing_required(names, required)
    if missing:
        raise FetchError("the record is incomplete: %d required file(s) missing after layout "
                         "(pass --allow-partial for a partial record):\n  %s" % (len(missing), "\n  ".join(missing)))
    stems = stems_ready(target, names)
    if not stems:
        raise FetchError("no complete capture (%s) after layout" % ", ".join(GATE_REQUIRED))
    return stems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--record", help="Zenodo record id, record URL or DOI")
    src.add_argument("--mirror", help="local directory holding the record's files")
    ap.add_argument("--target", required=True, help="directory to lay the corpus out in")
    ap.add_argument("--keep-downloads", action="store_true", help="keep <target>/_download after --record")
    ap.add_argument("--allow-partial", action="store_true",
                    help="accept a record without every published capture (at least one complete capture)")
    args = ap.parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    try:
        stems = fetch(target, record=args.record, mirror=Path(args.mirror) if args.mirror else None,
                      required=frozenset() if args.allow_partial else REQUIRED_FILES)
    except (FetchError, OSError, lzma.LZMAError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    if args.record and not args.keep_downloads:
        shutil.rmtree(target / "_download", ignore_errors=True)
    for stem in stems:
        print("capture ready: %s" % stem)
    print("export MEMDIVER_SECRETS_CORPUS=%s" % shlex.quote(str(target)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
