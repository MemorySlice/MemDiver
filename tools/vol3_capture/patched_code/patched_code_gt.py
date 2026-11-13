#!/usr/bin/env python3
"""Code-patch ground truth (capture v2d, ``--patched-code``; runs IN the guest as root).

Three processes run the SAME binary (``patch_target``), so their text pages
share one page-cache page per site unless the process changed it:

  hook     ``patch_target hook``: mprotect + overwrite the first bytes of
           ``patch_me()`` with a branch to ``hook_impl()`` (inline hook)
  int3     ``patch_target idle`` + ``patch_tracer``: a ptrace-attached tracer
           POKETEXTs 0xCC over the first byte of ``bp_target()`` (breakpoint)
  control  ``patch_target idle``, untouched

A patched site lives on a private anonymous COW copy of the file page; the
control maps the clean page-cache page, so its pagemap gives the page-cache PFN.

Subcommands
-----------
  start BINARY TRACER WORKDIR   start every role not already running (detached,
                                alive at dump time); WORKDIR/plan.json
  collect WORKDIR OUT_JSON      one record per role -> OUT_JSON ``{"records": [...]}``,
                                folded into the sidecar by ``gt_json.py patched-code``

Python 3 standard library only. The pagemap / kpageflags / smaps helpers come
from ../sibling_frames.py.
"""

from __future__ import annotations

import ctypes
import json
import mmap
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sibling_frames import (  # noqa: E402  (path set up above)
    PAGE, _read_u64_at, decode_kpageflags, decode_pagemap_entry, parse_maps,
    parse_smaps_rollup,
)

ROLES = ("hook", "int3", "control")
MODES = {"hook": "hook", "int3": "idle", "control": "idle"}
SYMBOLS = ("patch_me", "bp_target")
PRIMARY_SITE = {"hook": "patch_me", "int3": "bp_target", "control": "patch_me"}
SITE_BYTES = 16
REPORT_TIMEOUT_S = 60
INT3 = 0xCC


# --- pure helpers (fixture-testable) -----------------------------------------------------------


def vma_covering(maps_text: str, va: int) -> dict | None:
    """The /proc/<pid>/maps entry whose [start, end) holds VA, with its raw line and dev."""
    for line in maps_text.splitlines():
        parsed = parse_maps(line)
        if parsed and parsed[0]["start"] <= va < parsed[0]["end"]:
            parts = line.split()
            return {**parsed[0], "dev": parts[3], "line": line.rstrip()}
    return None


def file_offset_of(vma: dict | None, va: int) -> int | None:
    """File offset of VA through a file-backed mapping (None for anonymous ones)."""
    if vma is None or not vma["inode"]:
        return None
    return vma["offset"] + (va - vma["start"])


def differing_offsets(a: bytes | None, b: bytes | None) -> list[int] | None:
    if a is None or b is None:
        return None
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def parse_tracer_pid(status_text: str) -> int | None:
    for line in status_text.splitlines():
        if line.startswith("TracerPid:"):
            return int(line.split()[1])
    return None


def patch_spec(role: str, report: dict, tracer_report: dict | None) -> dict:
    """Where the role's process (or its tracer) changed the code, and how."""
    if role == "hook":
        return {"patched_va": report.get("patch_me"), "patch_length": report.get("patch_len"),
                "patch_bytes_hex": report.get("patch_hex"), "patch_kind": "inline-hook-branch"}
    if role == "int3":
        tr = tracer_report or {}
        return {"patched_va": tr.get("breakpoint_va"), "patch_length": tr.get("patch_len", 1),
                "patch_bytes_hex": tr.get("patch_hex", "cc"), "patch_kind": "ptrace-int3"}
    return {"patched_va": None, "patch_length": 0, "patch_bytes_hex": None, "patch_kind": None}


# --- procfs / file readers -----------------------------------------------------------------------


def _read(path: str, binary: bool = False):
    with open(path, "rb" if binary else "r") as fh:
        return fh.read()


def _read_at(path: str, offset: int, length: int) -> bytes | None:
    try:
        with open(path, "rb", buffering=0) as fh:
            fh.seek(offset)
            data = fh.read(length)
        return data if len(data) == length else None
    except (OSError, OverflowError, ValueError):
        return None


def file_page_resident(path: str, page_offset: int) -> bool | None:
    """Is the file page at PAGE_OFFSET in the page cache? mincore() on a fresh read-only
    mapping that is never touched, so the check itself faults nothing in."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int64]
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        addr = libc.mmap(None, PAGE, mmap.PROT_READ, mmap.MAP_SHARED, fd, page_offset)
        if addr is None or addr == ctypes.c_void_p(-1).value:
            return None
        try:
            vec = (ctypes.c_ubyte * 1)()
            if libc.mincore(ctypes.c_void_p(addr), PAGE, vec) != 0:
                return None
            return bool(vec[0] & 1)
        finally:
            libc.munmap(ctypes.c_void_p(addr), PAGE)
    finally:
        os.close(fd)


def page_frame(proc: str, pid: int, va: int) -> dict:
    """pagemap entry of VA's page + kpagecount / kpageflags of its PFN."""
    entry = _read_u64_at(f"{proc}/{pid}/pagemap", va // PAGE)
    flags = decode_pagemap_entry(entry) if entry is not None else None
    pfn = flags["pfn"] if flags else None
    kflags = _read_u64_at(f"{proc}/kpageflags", pfn) if pfn is not None else None
    return {
        "pfn": pfn, "pagemap_flags": flags,
        "kpagecount": _read_u64_at(f"{proc}/kpagecount", pfn) if pfn is not None else None,
        "kpageflags": None if kflags is None else f"0x{kflags:x}",
        "kpageflags_names": None if kflags is None else decode_kpageflags(kflags),
    }


def site_facts(proc: str, pid: int, maps_text: str, va: int, binary: str,
               resident_fn=file_page_resident) -> dict:
    """Everything about one code site of one process. The pagemap is read before
    /proc/<pid>/mem, so ``present`` reflects the state before this collector looked."""
    vma = vma_covering(maps_text, va)
    offset = file_offset_of(vma, va)
    frame = page_frame(proc, pid, va)
    memory = _read_at(f"{proc}/{pid}/mem", va, SITE_BYTES)
    original = _read_at(binary, offset, SITE_BYTES) if offset is not None else None
    page_offset = None if offset is None else offset & ~(PAGE - 1)
    return {
        "patch_va": f"0x{va:x}", "page_va": f"0x{va & ~(PAGE - 1):x}",
        "vma": vma["line"] if vma else None, "vma_perms": vma["perms"] if vma else None,
        "vma_start": f"0x{vma['start']:x}" if vma else None,
        "vma_file_offset": vma["offset"] if vma else None,
        "file_offset": offset, "file_page_offset": page_offset,
        "original_bytes_hex": original.hex() if original is not None else None,
        "memory_bytes_hex": memory.hex() if memory is not None else None,
        "differing_offsets": differing_offsets(original, memory),
        **frame,
        "page_cache_resident": None if page_offset is None else resident_fn(binary, page_offset),
        "page_cache_resident_method": "mincore on a fresh untouched PROT_READ mapping of the binary",
        "page_cache_pfn": None, "page_cache_pfn_source": None,
    }


def process_identity(proc: str, pid: int) -> dict:
    try:
        stat = _read(f"{proc}/{pid}/stat")
        state = stat[stat.rindex(")") + 2:].split()[0]
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        exe = os.readlink(f"{proc}/{pid}/exe")
        st = os.stat(f"{proc}/{pid}/exe")
    except (OSError, ValueError) as exc:
        return {"alive": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"alive": state not in ("Z", "X"), "state": state, "comm": comm, "exe": exe,
            "st_dev": st.st_dev, "st_ino": st.st_ino}


def _smaps(proc: str, pid: int) -> dict:
    try:
        text = _read(f"{proc}/{pid}/smaps_rollup")
    except OSError as exc:
        return {"smaps_rollup": {"error": str(exc)}, "smaps_rollup_text": None}
    return {"smaps_rollup": parse_smaps_rollup(text), "smaps_rollup_text": text}


# --- records -------------------------------------------------------------------------------------


def _addr(report: dict, symbol: str) -> int | None:
    value = report.get(symbol)
    return int(value, 16) if value else None


def build_record(proc: str, role: str, entry: dict, binary: str,
                 resident_fn=file_page_resident) -> dict:
    """One ``patched_code[]`` record (page-cache PFN filled later from the control)."""
    pid, report = entry["pid"], entry.get("report", {})
    tracer = entry.get("tracer") or {}
    record: dict = {"role": role, "pid": pid, "mode": MODES[role], "binary": binary,
                    "report": report, **process_identity(proc, pid)}
    try:
        bst = os.stat(binary)
        record["binary_st_dev"], record["binary_st_ino"] = bst.st_dev, bst.st_ino
    except OSError:
        record["binary_st_dev"] = record["binary_st_ino"] = None
    record["sites"] = {}
    if record["alive"]:
        maps_text = _read(f"{proc}/{pid}/maps")
        for symbol in SYMBOLS:
            va = _addr(report, symbol)
            if va is not None:
                record["sites"][symbol] = site_facts(proc, pid, maps_text, va, binary, resident_fn)
        record.update(_smaps(proc, pid))
    record["patch_symbol"] = PRIMARY_SITE[role]
    record.update(record["sites"].get(PRIMARY_SITE[role], {}))
    record.update(patch_spec(role, report, tracer.get("report")))
    if role == "int3":
        record.update(_tracer_facts(proc, pid, tracer))
    return record


def _tracer_facts(proc: str, pid: int, tracer: dict) -> dict:
    tr = tracer.get("report") or {}
    try:
        from_status = parse_tracer_pid(_read(f"{proc}/{pid}/status"))
    except OSError:
        from_status = None
    tracer_pid = tracer.get("pid")
    return {"tracer_pid": tracer_pid, "tracer_pid_from_status": from_status,
            "tracer_alive": bool(tracer_pid) and process_identity(proc, tracer_pid)["alive"],
            "breakpoint_va": tr.get("breakpoint_va"),
            "breakpoint_original_word": tr.get("original_word"),
            "breakpoint_patched_word": tr.get("patched_word")}


def fill_page_cache_pfns(records: list[dict]) -> None:
    """Page-cache PFN of every site = the control's PFN of that page (it maps the clean
    file page: present, file-backed, never written)."""
    control = next((r for r in records if r["role"] == "control"), None)
    if control is None:
        return
    for symbol, csite in control.get("sites", {}).items():
        flags = csite.get("pagemap_flags") or {}
        if csite.get("pfn") is None or not flags.get("file_or_shared_anon"):
            continue
        for record in records:
            site = record.get("sites", {}).get(symbol)
            if site is None:
                continue
            site["page_cache_pfn"] = csite["pfn"]
            site["page_cache_pfn_source"] = f"control pid {control['pid']} pagemap"
            if record.get("patch_symbol") == symbol:
                record["page_cache_pfn"] = site["page_cache_pfn"]
                record["page_cache_pfn_source"] = site["page_cache_pfn_source"]


def _site_clean(site: dict | None) -> bool:
    return bool(site) and site.get("differing_offsets") == []


def _site_patched(site: dict | None, length: int | None, patch_hex: str | None) -> bool:
    if not site or not length or site.get("memory_bytes_hex") is None:
        return False
    in_patch = site.get("differing_offsets") or []
    applied = site["memory_bytes_hex"][: 2 * length] == (patch_hex or "")
    return applied and bool(in_patch) and max(in_patch) < length


def _anon(site: dict | None) -> bool:
    flags = (site or {}).get("pagemap_flags") or {}
    return bool(flags.get("present")) and not flags.get("file_or_shared_anon")


def _file_page(site: dict | None) -> bool:
    flags = (site or {}).get("pagemap_flags") or {}
    return bool(flags.get("present")) and bool(flags.get("file_or_shared_anon"))


def consistency(record: dict) -> dict:
    """In-guest self-checks: does the procfs truth match the role's claim?"""
    sites, role = record.get("sites", {}), record["role"]
    primary = sites.get(record["patch_symbol"])
    others = [s for name, s in sites.items() if name != record["patch_symbol"]]
    checks = {
        "alive": bool(record.get("alive")),
        "same_binary_inode": record.get("st_ino") is not None
        and (record.get("st_dev"), record.get("st_ino"))
        == (record.get("binary_st_dev"), record.get("binary_st_ino")),
        "both_sites_found": set(sites) == set(SYMBOLS),
        "site_in_exec_file_vma": bool(primary) and primary.get("file_offset") is not None
        and "x" in (primary.get("vma_perms") or ""),
        "other_sites_clean": bool(others) and all(_site_clean(s) for s in others),
    }
    if role == "control":
        checks["site_clean"] = _site_clean(primary)
        checks["site_on_file_page"] = all(_file_page(s) for s in sites.values()) and bool(sites)
    else:
        checks["site_patched"] = _site_patched(primary, record.get("patch_length"),
                                               record.get("patch_bytes_hex"))
        checks["site_on_anon_cow_page"] = _anon(primary)
    if role == "int3":
        checks["tracer_attached"] = bool(record.get("tracer_alive")) and \
            record.get("tracer_pid") is not None and \
            record.get("tracer_pid_from_status") == record.get("tracer_pid")
    checks["failed"] = sorted(k for k, v in checks.items() if v is not True)
    checks["ok"] = not checks["failed"]
    return checks


def collect(workdir: str, proc: str = "/proc", resident_fn=file_page_resident) -> dict:
    plan = json.loads(_read(os.path.join(workdir, "plan.json")))
    records = [build_record(proc, role, plan["roles"][role], plan["binary"], resident_fn)
               for role in ROLES if role in plan["roles"]]
    fill_page_cache_pfns(records)
    for record in records:
        record["consistency"] = consistency(record)
    return {"collected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "binary": plan["binary"], "records": records}


# --- starting the processes (guest only) ---------------------------------------------------------


def _detached(argv: list[str]) -> None:
    subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


def _wait_report(path: str) -> dict:
    deadline = time.time() + REPORT_TIMEOUT_S
    while time.time() < deadline:
        if os.path.exists(path):
            return json.loads(_read(path))
        time.sleep(0.2)
    raise SystemExit(f"timeout waiting for {path}")


def _alive(pid) -> bool:
    return bool(pid) and process_identity("/proc", pid).get("alive", False)


def _launch(argv: list[str], report_path: str) -> dict:
    if os.path.exists(report_path):
        os.unlink(report_path)
    _detached(argv)
    return _wait_report(report_path)


def start_role(role: str, binary: str, tracer: str, workdir: str, old: dict) -> dict:
    """Start ROLE unless its process (and, for int3, its tracer) is still alive."""
    if _alive(old.get("pid")) and (role != "int3" or _alive((old.get("tracer") or {}).get("pid"))):
        print(f"{role}: already running pid={old['pid']}")
        return old
    report_path = os.path.join(workdir, f"{role}.report.json")
    report = _launch([binary, MODES[role], report_path], report_path)
    entry = {"pid": report["pid"], "report_path": report_path, "report": report}
    if role == "int3":
        tpath = os.path.join(workdir, "int3.tracer.report.json")
        treport = _launch([tracer, str(report["pid"]), report["bp_target"], tpath], tpath)
        entry["tracer"] = {"pid": treport["tracer_pid"], "report_path": tpath, "report": treport}
    print(f"{role}: started pid={entry['pid']}")
    return entry


def start(binary: str, tracer: str, workdir: str) -> None:
    os.makedirs(workdir, exist_ok=True)
    plan_path = os.path.join(workdir, "plan.json")
    old = json.loads(_read(plan_path)) if os.path.exists(plan_path) else {"roles": {}}
    if old.get("binary") != binary:
        old = {"roles": {}}
    plan = {"binary": binary, "tracer": tracer, "roles": {}}
    for role in ROLES:
        plan["roles"][role] = start_role(role, binary, tracer, workdir, old["roles"].get(role, {}))
    with open(plan_path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2)


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "start":
        start(argv[1], argv[2], argv[3])
        return 0
    if len(argv) == 3 and argv[0] == "collect":
        doc = collect(argv[1])
        with open(argv[2], "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        bad = [r["role"] for r in doc["records"] if not r["consistency"]["ok"]]
        print(f"patched_code collect: {len(doc['records'])} records, inconsistent: {bad}")
        return 0
    sys.stderr.write(__doc__ or "")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
