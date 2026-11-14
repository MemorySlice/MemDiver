"""An oracle sample taken from a memory image's own page cache (no sidecar, no disk).

A gocryptfs daemon inside a captured image has its vault's ciphertext file in
the kernel page cache. This module finds the daemon's cipher dir from the
image alone (``linux.psaux`` argv + ``linux.mountinfo`` FUSE source), lists
the cached files under it (``linux.pagecache.Files``) and dumps one resident
ciphertext file (plus ``gocryptfs.conf``) with ``linux.pagecache.InodePages
--dump``. The resulting directory is a vault sample the ``gocryptfs-gcm``
format oracle accepts.

Every vol run passes ``-p <memdiver>/vol3plugins``: stock ``linux.pagecache.*``
returns zero rows on a 5-level-paging (LA57) image, silently and with exit 0,
and the repo's stacker is what makes it work there.

Nothing here raises into synthesis: every failure is a coded ``reason`` in the
returned meta and the sample is ``None``.
"""

from __future__ import annotations

import dataclasses
import logging
import shlex
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("memdiver.app.image_vault_sample")

VOL_TIMEOUT_S = 1800
#: ``linux.pagecache.Files`` lists ~35k files as JSON.
LISTING_CAP = 256 * 1024 * 1024

#: ``run(plugin, plugin_args, output_dir) -> (rows, display_command)``.
VolRunner = Callable[[str, Sequence[str], Optional[Path]], Tuple[List[dict], str]]


@dataclasses.dataclass(frozen=True)
class VaultKind:
    """How one encrypted-vault family shows up in an image."""

    daemon: str                       # process name (basename of argv[0])
    fstype: str                       # mountinfo FSTYPE of its mount
    skip_names: Tuple[str, ...]       # metadata files, never the ciphertext sample
    keep_names: Tuple[str, ...]       # metadata files the sample needs beside it


VAULT_KINDS: Dict[str, VaultKind] = {
    "gocryptfs": VaultKind(
        daemon="gocryptfs", fstype="fuse.gocryptfs",
        skip_names=("gocryptfs.conf", "gocryptfs.diriv"), keep_names=("gocryptfs.conf",)),
}


class _Failure(Exception):
    """An expected, coded way to end without a sample."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code, self.detail = code, detail


# -- vol runner --------------------------------------------------------------

def make_vol_runner(image: "str | Path", isf: "str | Path", work: Path, cache_path: "str | Path",
                    *, vol_bin: Optional[str] = None) -> VolRunner:
    """A :data:`VolRunner` over the real ``engine.vol3_subproc`` (private cache, ``-p vol3plugins``)."""
    from memdiver.app.vol3_synth import vol3_plugin_dir
    from memdiver.engine import vol3_subproc

    Path(cache_path).mkdir(parents=True, exist_ok=True)  # vol unlinks inside it and dies if absent
    launcher = vol3_subproc.resolve_launcher(vol_bin=vol_bin)
    plugin_dir = Path(vol3_plugin_dir()["path"])
    symbols = _symbol_dir(isf, work)

    def run(plugin: str, args: Sequence[str], out: Optional[Path]) -> Tuple[List[dict], str]:
        spec = dataclasses.replace(
            vol3_subproc.named_plugin_spec(plugin, Path(image), plugin_dirs=[plugin_dir],
                                           symbol_dirs=[symbols], plugin_args=args,
                                           output_dir=out),
            cache_path=str(cache_path))
        done = vol3_subproc.run_vol(launcher, spec, timeout=VOL_TIMEOUT_S,
                                    stdout_cap=LISTING_CAP).raise_for_status()
        run.framework = done.framework  # type: ignore[attr-defined]
        return done.rows, spec.display_command()

    return run


def _symbol_dir(isf: "str | Path", work: Path) -> Path:
    """A ``-s`` directory for *isf*: the dir itself, or a ``linux/`` dir linking the file."""
    isf = Path(isf).resolve()
    if isf.is_dir():
        return isf
    from memdiver.engine.vol3_subproc import isf_symbol_dir

    return isf_symbol_dir(isf, work / "sym")


# -- locating the vault ------------------------------------------------------

def _as_int(value: Any) -> int:
    """A vol JSON cell as an int (a number, or text such as ``0x13431ac7``)."""
    return int(value, 0) if isinstance(value, str) else int(value)


def _row_for_pid(rows: Sequence[dict], pid: int) -> Optional[dict]:
    return next((r for r in rows if int(r.get("PID", -1)) == pid), None)


def _argv_paths(argv: str, kind: VaultKind) -> Optional[Tuple[str, str]]:
    """``(cipher_dir, mountpoint)`` from ``<daemon> [flags] <cipher_dir> <mountpoint>``."""
    try:
        tokens = shlex.split(argv)
    except ValueError:
        tokens = argv.split()
    if len(tokens) < 3 or Path(tokens[0]).name != kind.daemon:
        return None
    return tokens[-2], tokens[-1]


def _mount_source(mounts: Sequence[dict], kind: VaultKind, mountpoint: str) -> Optional[str]:
    for row in mounts:
        if row.get("FSTYPE") == kind.fstype and row.get("MOUNT_POINT") == mountpoint:
            return str(row["MOUNT_SRC"])
    return None


def _sole_mount_source(mounts: Sequence[dict], kind: VaultKind) -> Optional[str]:
    sources = {str(r["MOUNT_SRC"]) for r in mounts if r.get("FSTYPE") == kind.fstype}
    return sources.pop() if len(sources) == 1 else None


def find_cipher_dir(run: VolRunner, pid: int, kind: VaultKind,
                    commands: List[str]) -> Tuple[str, str]:
    """``(cipher_dir, how)``: the mount source of the pid's FUSE mount, else its argv."""
    ps_rows, command = run("linux.psaux", (), None)
    commands.append(command)
    row = _row_for_pid(ps_rows, pid)
    paths = _argv_paths(str(row.get("ARGS", "")), kind) if row else None
    if row and paths is None:
        raise _Failure("vault.not_a_daemon", f"pid {pid} ({row.get('COMM')}) is not a {kind.daemon} daemon")
    mount_rows, command = run("linux.mountinfo", (), None)
    commands.append(command)
    if paths is not None:
        source = _mount_source(mount_rows, kind, paths[1])
        return (source, "mountinfo") if source else (paths[0], "argv")
    source = _sole_mount_source(mount_rows, kind)
    if source is None:
        raise _Failure("vault.not_found", f"no process {pid} in psaux and no single {kind.fstype} mount")
    return source, "mountinfo"


# -- picking and dumping the files ------------------------------------------

def _is_resident_file(row: dict, prefix: str) -> bool:
    return (str(row.get("FilePath", "")).startswith(prefix) and row.get("FileType") == "REG"
            and int(row.get("CachedPages", 0)) >= int(row.get("InodePages", 0)) > 0)


def resident_files(listing: Sequence[dict], cipher_dir: str) -> Dict[str, dict]:
    """``{file name: listing row}`` of the fully cached regular files directly under *cipher_dir*."""
    prefix = cipher_dir.rstrip("/") + "/"
    return {Path(r["FilePath"]).name: r for r in listing if _is_resident_file(r, prefix)}


def _content_candidates(files: Dict[str, dict], kind: VaultKind) -> List[dict]:
    rows = [r for name, r in files.items() if name not in kind.skip_names]
    return sorted(rows, key=lambda r: int(r.get("InodeSize", 0)))


def _dump_inode(run: VolRunner, row: dict, dump_dir: Path, commands: List[str]) -> Tuple[Optional[Path], int]:
    """Dump one inode's cached pages: ``(file, resident page count)``; file is ``None`` without page 0."""
    inode = _as_int(row["InodeAddr"])
    dump_dir.mkdir(parents=True, exist_ok=True)
    rows, command = run("linux.pagecache.InodePages", ("--inode", f"{inode:#x}", "--dump"), dump_dir)
    commands.append(command)
    pages = [int(r["Index"]) for r in rows if "Index" in r]
    dumped = dump_dir / f"inode_{inode:#x}.dmp"
    return (dumped if 0 in pages and dumped.is_file() else None), len(pages)


def _place(dumped: Path, name: str, vault_dir: Path) -> Path:
    vault_dir.mkdir(parents=True, exist_ok=True)
    target = vault_dir / name
    dumped.replace(target)
    return target


def _pick_and_dump(run: VolRunner, files: Dict[str, dict], kind: VaultKind, vault_dir: Path,
                   commands: List[str]) -> Tuple[str, dict, int]:
    """Dump the smallest resident ciphertext file (and the kept metadata); ``(name, row, pages)``."""
    for row in _content_candidates(files, kind):
        name = Path(row["FilePath"]).name
        dumped, pages = _dump_inode(run, row, vault_dir.parent / f"{vault_dir.name}_dump", commands)
        if dumped is not None:
            _place(dumped, name, vault_dir)
            return name, row, pages
    raise _Failure("vault.nothing_resident", "no ciphertext file with page 0 in the page cache")


def _dump_metadata(run: VolRunner, files: Dict[str, dict], kind: VaultKind, vault_dir: Path,
                   commands: List[str]) -> List[str]:
    kept = []
    for name in kind.keep_names:
        row = files.get(name)
        dumped = _dump_inode(run, row, vault_dir.parent / f"{vault_dir.name}_dump", commands)[0] if row else None
        if dumped is not None:
            _place(dumped, name, vault_dir)
            kept.append(name)
    return kept


# -- the product helper ------------------------------------------------------

def _vol_version(run: VolRunner) -> Optional[str]:
    return getattr(run, "framework", None)


def _build(run: VolRunner, pid: int, kind: VaultKind, work: Path, meta: Dict[str, Any]) -> Path:
    commands: List[str] = meta["commands"]
    cipher_dir, how = find_cipher_dir(run, pid, kind, commands)
    meta.update(cipher_dir=cipher_dir, cipher_dir_source=how)
    listing, command = run("linux.pagecache.Files", (), None)
    commands.append(command)
    files = resident_files(listing, cipher_dir)
    if not files:
        raise _Failure("vault.nothing_resident", f"no file under {cipher_dir} is fully cached")
    vault_dir = work / f"vault_{pid}"
    name, row, pages = _pick_and_dump(run, files, kind, vault_dir, commands)
    meta.update(file=name, path=f"{cipher_dir.rstrip('/')}/{name}", inode=f"{_as_int(row['InodeAddr']):#x}",
                resident_pages=pages, metadata_files=_dump_metadata(run, files, kind, vault_dir, commands))
    return vault_dir


def vault_sample_from_image(
    image: "str | Path", isf: "str | Path", pid: int, kind: str = "gocryptfs", *,
    out_dir: "str | Path", cache_path: "str | Path", vol_bin: Optional[str] = None,
    runner: Optional[VolRunner] = None,
) -> Tuple[Optional[Path], Dict[str, Any]]:
    """Recover *pid*'s vault sample from *image*'s page cache: ``(sample_dir | None, meta)``.

    ``sample_dir`` holds the dumped ciphertext file (+ ``gocryptfs.conf`` when
    cached): hand it to the format oracle as ``oracle_sample_path``. ``meta``
    always has ``ok``, ``kind``, ``pid``, ``commands`` and ``vol``; on success
    also ``path`` (in-image), ``file``, ``inode``, ``resident_pages``,
    ``cipher_dir`` and ``cipher_dir_source``; on failure ``reason`` (a code) and
    ``detail``. *runner* replaces the real vol runner (tests).
    """
    meta: Dict[str, Any] = {"ok": False, "kind": kind, "pid": pid, "commands": [], "vol": None}
    try:
        spec = VAULT_KINDS.get(kind)
        if spec is None:
            raise _Failure("vault.unsupported_kind", f"no page-cache vault recipe for {kind!r}")
        work = Path(out_dir)
        work.mkdir(parents=True, exist_ok=True)
        run = runner or make_vol_runner(image, isf, work, cache_path, vol_bin=vol_bin)
        sample = _build(run, pid, spec, work, meta)
        meta.update(ok=True, vol=_vol_version(run))
        return sample, meta
    except _Failure as failure:
        meta.update(reason=failure.code, detail=failure.detail)
    except Exception as exc:  # noqa: BLE001 - synthesis must never see a raise from here
        logger.debug("vault sample from image failed: %r", exc)
        meta.update(reason="vault.vol_failed", detail=f"{type(exc).__name__}: {exc}")
    return None, meta
