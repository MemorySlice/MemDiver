"""Directory datasets for the Zenodo record: selection, deterministic tars, leak scan, size report.

A directory dataset (the wireguard-go lifecycle runs, the SSH ``.msl`` corpus) is published as one
deterministic ``<name>.<unit>.tar.xz`` per top-level directory (a run / a session) plus its
top-level files verbatim. A PROFILE says which files are dropped and whether each unit gets a
regenerated ``SHA256SUMS`` (``<sha256>  ./<path>``, sorted, the layout of the source runs).

Tars are reproducible: members sorted, regular files only, uid/gid 0, empty owner names, one fixed
mtime, mode 0644 (0755 when executable), GNU format. ``deterministic_tar_gz`` builds the demo
tarball the same way (gzip header mtime 0), so a rebuild is byte-identical.
"""

from __future__ import annotations

import collections
import fnmatch
import gzip
import hashlib
import io
import lzma
import os
import shutil
import tarfile
import time
import zlib
from pathlib import Path

from package_zenodo import sha256_file, xz_pipe

FIXED_MTIME = 1795132800           # 2026-11-20T00:00:00Z, the mtime of the published demo tarball
BLOCK = 1 << 20
PROFILES = {
    # wireguard-go key-lifecycle runs: every dump + .maps.txt, residency, events/verify/crosscheck,
    # PROVENANCE; no packet captures, keylogs, PSK ground truth, run log or debugger logs. The redacted
    # archive's REDACTION.md describes the private working copy; the record README describes the redaction.
    "wggo-lifecycle": {
        "exclude": ("*/captures/*.pcap", "*/keylogs/*", "psk_ground_truth.json", "run_experiment.log",
                    "dlv_*.log", ".gitkeep", "SHA256SUMS", ".DS_Store", "REDACTION.md"),
        "unit_sums": True,
    },
    # SSH .msl corpus (sessions + rig); gt.json key bytes are published by owner decision.
    "ssh-msl": {
        "exclude": ("*.pcap", "*.pcapng", "*.pcap.gz", ".DS_Store", "__pycache__/*", "*.pyc"),
        "unit_sums": False,
    },
}


# --------------------------------------------------------------------------- selection


def _excluded(rel: str, patterns) -> str | None:
    """The first pattern that drops ``rel`` (a pattern without ``/`` matches the base name)."""
    base = rel.rsplit("/", 1)[-1]
    for pat in patterns:
        target = rel if "/" in pat else base
        if fnmatch.fnmatchcase(target, pat) or (pat.endswith("/*") and ("/" + pat[:-2] + "/") in "/" + rel):
            return pat
    return None


def select_tree(root, profile: dict) -> dict:
    """``{"units": {unit: [rel paths]}, "top": [names], "dropped": Counter(pattern)}``."""
    root = Path(root)
    units, top, dropped = collections.defaultdict(list), [], collections.Counter()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            rel = Path(dirpath, name).relative_to(root).as_posix()
            pat = _excluded(rel, profile["exclude"])
            if pat:
                dropped[pat] += 1
            elif "/" in rel:
                unit, inner = rel.split("/", 1)
                units[unit].append(inner)
            else:
                top.append(rel)
    return {"units": {u: sorted(f) for u, f in sorted(units.items())}, "top": sorted(top),
            "dropped": dropped}


def selected_paths(root, selection: dict) -> list:
    root = Path(root)
    return [root / u / f for u, fs in selection["units"].items() for f in fs] + \
        [root / t for t in selection["top"]]


# --------------------------------------------------------------------------- deterministic tar


def unit_sums(unit_dir, files) -> bytes:
    """``SHA256SUMS`` of a unit: ``<sha256>  ./<path>`` per file, sorted by path."""
    return "".join("%s  ./%s\n" % (sha256_file(Path(unit_dir) / f), f) for f in sorted(files)).encode()


def _tarinfo(name: str, size: int, executable: bool, mtime: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = size, mtime, 0o755 if executable else 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


class _HashingReader:
    """Read-through file object that hashes every byte it hands out."""

    def __init__(self, inner):
        self.inner, self.h = inner, hashlib.sha256()

    def read(self, size=-1):
        data = self.inner.read(size)
        self.h.update(data)
        return data


class _HashingSink:
    """A write-only file object that hashes and counts what passes through to ``inner``."""

    def __init__(self, inner):
        self.inner, self.h, self.size = inner, hashlib.sha256(), 0

    def write(self, data) -> int:
        self.h.update(data)
        self.size += len(data)
        if self.inner is not None:
            self.inner.write(data)
        return len(data)

    def flush(self) -> None:
        if self.inner is not None and hasattr(self.inner, "flush"):
            self.inner.flush()


def write_tar(sink, base, files, prefix: str = "", extra=None, mtime: int = FIXED_MTIME) -> dict:
    """Deterministic tar of ``base/<files>`` (+ ``extra`` ``{name: bytes}``) into ``sink``.

    Returns ``{file: sha256}`` of the ``files`` members, hashed as they are tarred.
    """
    members = [(f, None) for f in files] + [(n, d) for n, d in (extra or {}).items()]
    digests = {}
    with tarfile.open(fileobj=sink, mode="w|", format=tarfile.GNU_FORMAT) as tar:
        for name, data in sorted(members):
            arcname = prefix + name
            if data is not None:
                tar.addfile(_tarinfo(arcname, len(data), False, mtime), io.BytesIO(data))
                continue
            path = Path(base) / name
            with open(path, "rb") as f:
                reader = _HashingReader(f)
                tar.addfile(_tarinfo(arcname, path.stat().st_size, os.access(path, os.X_OK), mtime), reader)
            digests[name] = reader.h.hexdigest()
    return digests


def copy_file(src, dst) -> str:
    """Copy ``src`` to ``dst``, hashing on the way; returns the sha256."""
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        sink = _HashingSink(fout)
        shutil.copyfileobj(fin, sink, BLOCK)
    return sink.h.hexdigest()


def tar_file(dst, base, files) -> dict:
    """Write the deterministic tar of ``base/<files>`` to ``dst`` in one pass; returns
    ``{"sha256": of dst, "members": {file: sha256}}``."""
    with open(dst, "wb") as f:
        sink = _HashingSink(f)
        members = write_tar(sink, base, files)
    return {"sha256": sink.h.hexdigest(), "members": members}


def deterministic_tar_gz(src_dir, dst, prefix: str, mtime: int = FIXED_MTIME) -> str:
    """``dst`` = gzip -9 (header mtime 0) of a deterministic tar of every file in ``src_dir``
    under ``<prefix>/``; returns its sha256."""
    files = sorted(p.relative_to(src_dir).as_posix() for p in Path(src_dir).rglob("*") if p.is_file())
    with open(dst, "wb") as f:
        sink = _HashingSink(f)
        with gzip.GzipFile(fileobj=sink, mode="wb", compresslevel=9, mtime=0, filename="") as gz:
            write_tar(gz, src_dir, files, prefix.rstrip("/") + "/", mtime=mtime)
    return sink.h.hexdigest()


def xz_tar_unit(base, files, dst, preset: str, extra=None) -> dict:
    """Write ``dst`` (``xz -T0 -<preset>`` of the deterministic tar); returns the sha256 of the tar
    (``sha256_decompressed``) and of ``dst`` (``sha256``), the tar size and the time taken."""
    started = time.monotonic()

    def produce(stdin):
        sink = _HashingSink(stdin)
        write_tar(sink, base, files, extra=extra)
        return sink

    sink, digest = xz_pipe(Path(dst), preset, produce, dst)
    return {"sha256_decompressed": sink.h.hexdigest(), "sha256": digest, "tar_bytes": sink.size,
            "seconds": round(time.monotonic() - started, 1)}


# --------------------------------------------------------------------------- size report


def _sample_offsets(total: int, budget: int, block: int) -> list:
    """Start offsets of ``budget // block`` blocks spread evenly over ``[0, total)``."""
    if total <= budget:
        return list(range(0, total, block))
    n = max(1, budget // block)
    step = total / n
    return [int(i * step) for i in range(n)]


def _read_virtual(files, offset: int, length: int) -> bytes:
    """``length`` bytes at ``offset`` of the concatenation of ``[(path, size)]``."""
    out = bytearray()
    for path, size in files:
        if offset >= size:
            offset -= size
            continue
        with open(path, "rb") as f:
            f.seek(offset)
            out += f.read(min(length - len(out), size - offset))
        offset = 0
        if len(out) >= length:
            break
    return bytes(out)


def estimate_sizes(paths, sample_mib: int = 64, block: int = BLOCK) -> dict:
    """Raw size and estimated ``xz -6`` / ``gzip -6`` sizes of a set of files.

    Exact when the set fits the sample budget; otherwise ``sample_mib`` MiB in 1 MiB blocks spread
    evenly over the concatenated files, each compressed alone (a slight over-estimate for xz,
    whose dictionary would span blocks).
    """
    files = [(Path(p), Path(p).stat().st_size) for p in paths]
    total = sum(s for _p, s in files)
    sampled = xz = gz = 0
    for off in _sample_offsets(total, sample_mib << 20, block):
        data = _read_virtual(files, off, block)
        sampled += len(data)
        xz += len(lzma.compress(data, preset=6))
        gz += len(zlib.compress(data, 6)) + 18 - 6            # gzip framing instead of zlib's
    exact = total <= (sample_mib << 20)
    scale = (total / sampled) if sampled else 0.0
    return {"files": len(files), "raw_bytes": total, "sampled_bytes": sampled, "exact": exact,
            "xz6_bytes": int(xz * scale), "gzip6_bytes": int(gz * scale)}
