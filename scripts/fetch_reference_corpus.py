#!/usr/bin/env python3
"""Download and verify the public corpus for make validate.

Two data records: the Linux record (LiME captures, wireguard-go runs, SSH ``.msl`` sessions)
and the Windows record (Windows 10 x64 image and ``ssh.exe`` minidumps). Give the Linux record
as a Zenodo ``--record`` or a local ``--mirror``, the Windows record as ``--windows-record`` or
``--windows-mirror`` (optional; either record alone works). Verify the source checksums before
laying out the files. Decompress XZ inputs and verify the decompressed checksums when available.

Layout under ``--target``: the LiME captures flat (``MEMDIVER_SECRETS_CORPUS``,
``MEMDIVER_TRAFFIC_CORPUS``); each ``<dataset>.<unit>.tar.xz`` unpacked into ``<dataset>/<unit>/``
(``wireguard-go-lifecycle/`` = ``MEMDIVER_WG_GO_CORPUS``, ``ssh-msl-corpus/`` =
``MEMDIVER_SSH_CORPUS``); the Windows record in ``windows/win10_x64/`` with ``symbols.tar``
unpacked into ``symbols/`` (``MEMDIVER_WINDOWS_CORPUS=<target>/windows``,
``MEMDIVER_WINDOWS_IMAGE=<target>/windows/win10_x64/win10_x64.raw``). A tarball is unpacked
while it is decompressed and hashed; it is never kept as a ``.tar`` file.

The current run must supply every required output. A file
left by an earlier run counts only if this run verifies it.
Use ``--allow-partial`` when the source contains at least one
complete capture but omits other required files. After success,
the script prints one ``export`` line per laid-out dataset; with the
Linux record the last line sets ``MEMDIVER_SECRETS_CORPUS``.

Example, from local copies of both records::

    python scripts/fetch_reference_corpus.py --mirror /data/zenodo_B1_linux \
        --windows-mirror /data/zenodo_B2_windows --target /data/corpus
"""

import argparse
import hashlib
import json
import lzma
import os
import re
import shlex
import shutil
import subprocess  # nosec B404 - cp -c / --reflink with fixed arguments
import sys
import tarfile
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
# Demo captures (v2f: SSH + kernel WireGuard traffic; v2g: wireguard-go traffic) are published
# like the reference captures, plus the packet captures of the guest traffic (.traffic.tar.xz).
DEMO_STEMS = (
    "ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic",
)
# per capture: the image, symbol table and ground truth, the guest artefacts the ground truth was
# taken from, and ps at dump time (.meta.json and .vol3_pslist.txt are published but optional)
PER_STEM_REQUIRED = GATE_REQUIRED + (".secrets.tar.gz", ".ps_at_dump.txt")
# v2b only: the encrypted containers of the mount proof (published as .containers.tar.xz).
# v2c publishes containers too, but nothing reads them, so they stay optional for a fetch.
# v2d and v2e have no containers.
V2B_REQUIRED = (".containers.tar",)
# demo captures: the packet captures of the guest test traffic (published as .traffic.tar.xz)
DEMO_REQUIRED = PER_STEM_REQUIRED + (".traffic.tar",)
# Directory datasets of the Linux record: one deterministic ``<dataset>.<unit>.tar.xz`` per run /
# session, unpacked into ``<target>/<dataset>/<unit>/``.
WGGO, SSH = "wireguard-go-lifecycle", "ssh-msl-corpus"
TREE_DATASETS = (WGGO, SSH)
WGGO_RUNS = ("run_20260808_125548", "run_20260810_120411", "run_20260821_140530_copyfate1",
             "run_20260821_141224_copyfate2", "run_20261112_124707_psk")
# the sessions the SSH rows read (the record's ``rig`` tarball is published but optional)
SSH_SESSIONS = ("S_go", "S_go_aes", "S_libssh", "S_libssh_r1", "S_libssh_r2", "S_libssh_r3", "S_libssh_r4",
                "S_libssh_r5", "S_paramiko", "S_wolfssh")
TREE_REQUIRED = frozenset(["%s.%s.tar" % (WGGO, run) for run in WGGO_RUNS]
                          + ["%s.%s.tar" % (SSH, s) for s in SSH_SESSIONS])
REQUIRED_FILES = frozenset(
    [stem + ext for stem in PUBLISHED_STEMS for ext in PER_STEM_REQUIRED]
    + [PUBLISHED_STEMS[2] + ext for ext in V2B_REQUIRED]
    + [stem + ext for stem in DEMO_STEMS for ext in DEMO_REQUIRED]) | TREE_REQUIRED
# The Windows record: laid out in ``<target>/windows/win10_x64/`` (the layout the Windows rows read).
WINDOWS_ROOT, WINDOWS_SET = "windows", "win10_x64"
WINDOWS_IMAGE = "win10_x64.raw"
WINDOWS_SYMBOLS = "symbols.tar"
WINDOWS_DUMPS = ("ssh_session1_pid9212.DMP", "ssh_session2_pid796.DMP", "ssh_session3_pid6128.DMP",
                 "ssh_session4_pid5996.DMP")
WINDOWS_REQUIRED = frozenset((WINDOWS_IMAGE, WINDOWS_SYMBOLS) + WINDOWS_DUMPS)
ZENODO_API = "https://zenodo.org/api/records/"
CHUNK = 16 << 20
USER_AGENT = "memdiver-fetch-reference-corpus"


class FetchError(RuntimeError):
    """The corpus could not be fetched or failed verification."""


# --------------------------------------------------------------------------- checksums


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


class _HashingReader:
    """Read-through file object that hashes every byte it hands out."""

    def __init__(self, inner):
        self.inner, self.h = inner, hashlib.sha256()

    def read(self, size=-1):
        data = self.inner.read(size)
        self.h.update(data)
        return data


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


def bad_files(source: Path, sums: dict, known: dict = None) -> dict:
    """``{name: "missing" | "sha256 mismatch"}`` of every listed file that does not verify.

    ``known`` holds the sha256 of files hashed while they were downloaded; those are not re-read.
    """
    known = known or {}
    bad = {}
    for name, digest in sorted(sums.items()):
        path = source / name
        if not path.is_file():
            bad[name] = "missing"
        elif (known[name] if name in known else sha256_file(path)) != digest:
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


def download(files: dict, dest: Path, opener=_open, log=print) -> dict:
    """Download each file into ``dest`` (atomic rename; files already present are re-verified later).

    The checksum lists are always downloaded again: a stale list left by an earlier run must
    never become the reference the data files are verified against. Returns ``{name: sha256}`` of
    the files downloaded now, hashed on the way to disk.
    """
    digests = {}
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
            reader = _HashingReader(resp)
            shutil.copyfileobj(reader, out, CHUNK)
        part.replace(target)
        digests[name] = reader.h.hexdigest()
    return digests


# --------------------------------------------------------------------------- layout


def laid_out_name(name: str) -> str:
    return name[:-3] if name.endswith(".xz") else name


def unpack_dir(target: Path, out_name: str):
    """Where the tarball ``out_name`` (a laid-out name) is unpacked, or None for a plain file.

    ``<dataset>.<unit>.tar`` of a directory dataset goes to ``<target>/<dataset>/<unit>``,
    ``symbols.tar`` to ``<target>/symbols``. Other ``.tar`` files (containers, traffic) stay files.
    """
    if out_name == WINDOWS_SYMBOLS:
        return target / "symbols"
    for dataset in TREE_DATASETS:
        prefix = dataset + "."
        if out_name.startswith(prefix) and out_name.endswith(".tar"):
            unit = out_name[len(prefix):-len(".tar")]
            if unit and "/" not in unit and "\\" not in unit and unit not in (".", ".."):
                return target / dataset / unit
    return None


def _safe_member(member: tarfile.TarInfo) -> bool:
    name = member.name
    return (member.isfile() or member.isdir()) and not name.startswith(("/", "\\")) \
        and ".." not in Path(name).parts


def unpack(src: Path, dest: Path, want: str, log=print) -> None:
    """Unpack the (``.xz``) tarball ``src`` into ``dest`` while hashing the tar stream.

    The stream must hash to ``want``; it is unpacked into ``<dest>.part`` and renamed only after
    the hash matched, so ``dest`` is either the verified tree or untouched. A marker beside
    ``dest`` records the verified sha256, so a re-run keeps a tree it already verified.
    """
    marker = dest.parent / (".%s.sha256" % dest.name)
    if dest.is_dir() and marker.is_file() and want and marker.read_text().strip() == want:
        log("kept      %s/ (sha256 ok)" % dest.relative_to(dest.parent.parent))
        return
    log("unpack    %s -> %s/" % (src.name, dest.name))
    part = dest.with_name(dest.name + ".part")
    shutil.rmtree(part, ignore_errors=True)
    part.mkdir(parents=True)
    opener = lzma.open if src.name.endswith(".xz") else open
    try:
        with opener(src, "rb") as raw:
            reader = _HashingReader(raw)
            with tarfile.open(fileobj=reader, mode="r|") as tar:
                for member in tar:
                    if not _safe_member(member):
                        raise FetchError("%s: refusing tar member %r" % (src.name, member.name))
                    tar.extract(member, part, set_attrs=False, **_EXTRACT_FILTER)
            for _block in iter(lambda: reader.read(CHUNK), b""):
                pass
        got = reader.h.hexdigest()
        if want and got != want:
            raise FetchError("%s: sha256 of the tar stream %s != expected %s" % (src.name, got, want))
    except BaseException:
        shutil.rmtree(part, ignore_errors=True)
        raise
    marker.unlink(missing_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    part.rename(dest)
    marker.write_text(got + "\n")


_EXTRACT_FILTER = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}


def _marker(dst: Path) -> Path:
    """The verified marker of a laid-out file: ``<sha256> <size> <mtime_ns>`` of ``dst``."""
    return dst.with_name(".%s.verified" % dst.name)


def _stat_key(dst: Path) -> str:
    st = dst.stat()
    return "%d %d" % (st.st_size, st.st_mtime_ns)


def mark_verified(dst: Path, digest: str) -> None:
    """Record that ``dst``, as it is now, hashes to ``digest``."""
    _marker(dst).write_text("%s %s\n" % (digest, _stat_key(dst)))


def still_verified(dst: Path, want: str) -> bool:
    """``dst`` hashes to ``want``: from its marker when size and mtime are unchanged, else by hashing
    it (and then marking it)."""
    if not dst.is_file() or not want:
        return False
    marker = _marker(dst)
    if marker.is_file() and marker.read_text().strip() == "%s %s" % (want, _stat_key(dst)):
        return True
    if sha256_file(dst) != want:
        return False
    mark_verified(dst, want)
    return True


def _clone(src: Path, dst: Path, hardlink: bool) -> bool:
    """``dst`` as a copy-on-write clone of ``src`` (or, with ``hardlink``, a hard link); False when
    neither works (different file systems, no clone support)."""
    dst.unlink(missing_ok=True)
    cmd = ["cp", "-c"] if sys.platform == "darwin" else ["cp", "--reflink=always"]
    if subprocess.run(cmd + [str(src), str(dst)], stderr=subprocess.DEVNULL).returncode == 0:  # nosec B603
        return True
    dst.unlink(missing_ok=True)
    if hardlink:
        try:
            os.link(src, dst)
            return True
        except OSError:
            pass
    return False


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


def lay_out(source: Path, target: Path, sums: dict, expected: dict, log=print, hardlink: bool = False) -> list:
    """Decompress or copy data files into the target directory.

    Use supplied output checksums to verify decompressed files. Return the
    names of files written and files kept after checksum verification.
    A plain file whose source was verified against the same sha256 is cloned (or, with
    ``hardlink``, hard-linked) instead of copied and hashed again.
    """
    target.mkdir(parents=True, exist_ok=True)
    done = []
    for name in sorted(n for n in sums if n not in RECORD_ONLY):
        out_name = laid_out_name(name)
        dst = target / out_name
        want = expected.get(out_name) or (None if name.endswith(".xz") else sums[name])
        tree = unpack_dir(target, out_name)
        if tree is not None:
            unpack(source / name, tree, want, log)
            done.append(out_name)
            continue
        if still_verified(dst, want):
            log("kept      %s (sha256 ok)" % out_name)
            done.append(out_name)
            continue
        log(("decompress" if name.endswith(".xz") else "copy      ") + " %s" % out_name)
        _marker(dst).unlink(missing_ok=True)
        if not name.endswith(".xz") and want == sums[name] and _clone(source / name, dst, hardlink):
            mark_verified(dst, want)
            done.append(out_name)
            continue
        opener = lzma.open if name.endswith(".xz") else open
        with opener(source / name, "rb") as reader:
            got = _write_atomic(dst, reader)
        if want and got != want:
            dst.unlink()
            raise FetchError("%s: sha256 after layout %s != expected %s" % (out_name, got, want))
        if want:
            mark_verified(dst, want)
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
    fresh = download(files, source, opener, log)
    sums = parse_sums((source / SUMS).read_text())
    bad = bad_files(source, sums, fresh)
    retry = {name: files[name] for name in bad if name in files}
    if retry:
        log("re-downloading %d file(s) that failed %s: %s" % (len(retry), SUMS, ", ".join(sorted(retry))))
        for name in retry:
            (source / name).unlink(missing_ok=True)
        fresh = download(retry, source, opener, log)
        bad = {name: why for name, why in bad.items() if name not in retry}
        bad.update(bad_files(source, {name: sums[name] for name in retry}, fresh))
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
    """Fetch the Linux record or read its mirror, verify its files and lay them out in the target.

    Require the current run to supply every required output and at least
    one complete capture. Return the stems of complete captures.
    """
    names = fetch_record(target, record, mirror, opener, log, required)
    stems = stems_ready(target, names)
    if not stems:
        raise FetchError("no complete capture (%s) after layout" % ", ".join(GATE_REQUIRED))
    return stems


def fetch_windows(target: Path, record: str = None, mirror: Path = None, opener=_open, log=print,
                  required=WINDOWS_REQUIRED) -> Path:
    """Fetch the Windows record (or read its mirror) into ``<target>/windows/win10_x64``; returns
    the ``MEMDIVER_WINDOWS_CORPUS`` directory (``<target>/windows``)."""
    root = Path(target) / WINDOWS_ROOT
    names = fetch_record(root / WINDOWS_SET, record, mirror, opener, log, required)
    if WINDOWS_IMAGE not in names and not any(n.endswith(".DMP") for n in names):
        raise FetchError("the Windows record holds neither the image nor a minidump")
    return root


def fetch_record(target: Path, record: str = None, mirror: Path = None, opener=_open, log=print,
                 required=REQUIRED_FILES) -> list:
    """Fetch one record (or read its mirror), verify it and lay it out; returns the laid-out names."""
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
    names = lay_out(source, target, sums, expected, log, hardlink=mirror is None)
    missing = missing_required(names, required)
    if missing:
        raise FetchError("the record is incomplete: %d required file(s) missing after layout "
                         "(pass --allow-partial for a partial record):\n  %s" % (len(missing), "\n  ".join(missing)))
    return names


def export_lines(target: Path, stems, windows: Path = None) -> list:
    """The ``export`` lines of what this run laid out; ``MEMDIVER_SECRETS_CORPUS`` comes last."""
    lines = []
    if windows is not None:
        lines.append("export MEMDIVER_WINDOWS_CORPUS=%s" % shlex.quote(str(windows)))
        image = windows / WINDOWS_SET / WINDOWS_IMAGE
        if image.is_file():
            lines.append("export MEMDIVER_WINDOWS_IMAGE=%s" % shlex.quote(str(image)))
    if stems is None:
        return lines
    for env, dataset in (("MEMDIVER_WG_GO_CORPUS", WGGO), ("MEMDIVER_SSH_CORPUS", SSH)):
        if (target / dataset).is_dir():
            lines.append("export %s=%s" % (env, shlex.quote(str(target / dataset))))
    if any(s in DEMO_STEMS for s in stems):
        lines.append("export MEMDIVER_TRAFFIC_CORPUS=%s" % shlex.quote(str(target)))
    lines.append("export MEMDIVER_SECRETS_CORPUS=%s" % shlex.quote(str(target)))
    return lines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--record", help="Linux record: Zenodo record id, record URL or DOI")
    src.add_argument("--mirror", help="Linux record: local directory holding the record's files")
    win = ap.add_mutually_exclusive_group()
    win.add_argument("--windows-record", help="Windows record: Zenodo record id, record URL or DOI")
    win.add_argument("--windows-mirror", help="Windows record: local directory holding the record's files")
    ap.add_argument("--target", required=True, help="directory to lay the corpus out in")
    ap.add_argument("--keep-downloads", action="store_true", help="keep <target>/_download after --record")
    ap.add_argument("--allow-partial", action="store_true",
                    help="accept a record without every published capture (at least one complete capture)")
    args = ap.parse_args(argv)
    linux = args.record is not None or args.mirror is not None
    windows = args.windows_record is not None or args.windows_mirror is not None
    if not linux and not windows:
        ap.error("give the Linux record (--record / --mirror), the Windows record "
                 "(--windows-record / --windows-mirror) or both")
    target = Path(args.target).expanduser().resolve()
    stems, windows_dir = None, None
    try:
        if linux:
            stems = fetch(target, record=args.record, mirror=Path(args.mirror) if args.mirror else None,
                          required=frozenset() if args.allow_partial else REQUIRED_FILES)
        if windows:
            windows_dir = fetch_windows(
                target, record=args.windows_record,
                mirror=Path(args.windows_mirror) if args.windows_mirror else None,
                required=frozenset() if args.allow_partial else WINDOWS_REQUIRED)
    except (FetchError, OSError, lzma.LZMAError, tarfile.TarError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    if not args.keep_downloads:
        if args.record:
            shutil.rmtree(target / "_download", ignore_errors=True)
        if args.windows_record:
            shutil.rmtree(target / WINDOWS_ROOT / WINDOWS_SET / "_download", ignore_errors=True)
    for stem in stems or []:
        print("capture ready: %s" % stem)
    for line in export_lines(target, stems, windows_dir):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
