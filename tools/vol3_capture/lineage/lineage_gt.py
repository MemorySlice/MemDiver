#!/usr/bin/env python3
"""Lineage edge cases for sibling grouping (capture v2c; runs IN the guest as root).

Sibling grouping decides "forked vs independent" from kernel fork-lineage
evidence (``mm->exe_file``, ``vma->anon_vma->root``, AT_RANDOM), not from the
ppid or the ASLR layout. These cases are built so that ppid and layout point
the wrong way:

  L1  ASLR-off UNRELATED   two independent ``setarch -R`` execs of one binary,
                           children of ONE holder shell (shared ppid, identical
                           layout) -> independent
  L2  ASLR-off FORKED      one ``setarch -R`` exec that forks 2 children
                           without exec -> forked (parent + both children)
  L3  REPARENTED FORKED    a parent forks 2 children and exits; both children
                           are reparented (no ppid link) -> forked
  L4  REPARENTED UNRELATED two separately started daemons (fork + parent exit),
                           both reparented -> independent

Subcommands
-----------
  start BINARY PIDDIR     start every case not already running; wait for all pidfiles
  collect PIDDIR OUT      procfs ground truth of every member -> OUT (JSON)

Python 3 standard library only.
"""

from __future__ import annotations

import json
import os
import platform
import struct
import subprocess
import sys
import time

AT_RANDOM = 25
AT_RANDOM_LEN = 16
ADDR_NO_RANDOMIZE = 0x0040000
PIDFILE_TIMEOUT_S = 120

# role -> pidfile name inside PIDDIR. "exits" marks a process that is expected
# to be gone at snapshot (the orphaning parent of L3, the launchers of L4).
CASES = [
    {"case": "L1", "title": "ASLR-off unrelated", "expected": "independent", "aslr": False,
     "reparented": False,
     "started_how": "one holder bash runs `setarch <arch> -R lineage_idle idle` twice in the "
                    "background and waits: two execs, one shared ppid (the holder)",
     "members": [{"role": "a", "pidfile": "L1.a.pid"}, {"role": "b", "pidfile": "L1.b.pid"}],
     "holder": "L1.holder.pid"},
    {"case": "L2", "title": "ASLR-off forked", "expected": "forked", "aslr": False,
     "reparented": False,
     "started_how": "a holder bash runs `setarch <arch> -R lineage_idle fork 2 L2`: one exec, "
                    "the parent forks 2 children without exec, all idle",
     "members": [{"role": "parent", "pidfile": "L2.parent.pid"},
                 {"role": "child1", "pidfile": "L2.child1.pid"},
                 {"role": "child2", "pidfile": "L2.child2.pid"}],
     "holder": "L2.holder.pid"},
    {"case": "L3", "title": "reparented forked", "expected": "forked", "aslr": True,
     "reparented": True,
     "started_how": "`setsid lineage_idle orphan 2 L3`: the parent forks 2 children without "
                    "exec, then exits; both children are reparented",
     "members": [{"role": "child1", "pidfile": "L3.child1.pid"},
                 {"role": "child2", "pidfile": "L3.child2.pid"}],
     "exited": [{"role": "parent", "pidfile": "L3.parent.pid"}]},
    {"case": "L4", "title": "reparented unrelated", "expected": "independent", "aslr": True,
     "reparented": True,
     "started_how": "`setsid lineage_idle daemon` run twice: each launcher forks one child "
                    "and exits; two execs, both children reparented",
     "members": [{"role": "a", "pidfile": "L4.a.pid"}, {"role": "b", "pidfile": "L4.b.pid"}]},
]


# --- procfs parsing (pure, fixture-testable) ---------------------------------------------------


def parse_stat(text: str) -> dict:
    """Fields of /proc/<pid>/stat; the comm may contain spaces and parentheses."""
    lpar, rpar = text.index("("), text.rindex(")")
    rest = text[rpar + 2:].split()
    return {"pid": int(text[:lpar]), "comm": text[lpar + 1:rpar], "state": rest[0],
            "ppid": int(rest[1]), "pgid": int(rest[2]), "sid": int(rest[3]),
            "starttime_ticks": int(rest[19])}


def parse_auxv(data: bytes, word: int = 8) -> dict:
    """``{type: value}`` from raw /proc/<pid>/auxv (native little-endian words)."""
    fmt = "<QQ" if word == 8 else "<II"
    out: dict = {}
    for off in range(0, len(data) - 2 * word + 1, 2 * word):
        key, val = struct.unpack_from(fmt, data, off)
        if key == 0:
            break
        out[key] = val
    return out


def parse_maps_layout(text: str, exe_path: str) -> dict:
    """Start VAs that ASLR moves: first exe mapping, [heap], [stack]."""
    layout = {"exe_base": None, "heap_start": None, "stack_start": None}
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        start = "0x" + parts[0].split("-")[0]
        name = parts[5].strip() if len(parts) == 6 else ""
        if name == exe_path and layout["exe_base"] is None:
            layout["exe_base"] = start
        elif name == "[heap]":
            layout["heap_start"] = start
        elif name == "[stack]":
            layout["stack_start"] = start
    return layout


# --- per-process ground truth -------------------------------------------------------------------


def _read(path: str, mode: str = "r"):
    with open(path, mode) as fh:
        return fh.read()


def at_random(proc: str, pid: int) -> dict:
    """AT_RANDOM address (from auxv) and its 16 bytes (read via /proc/<pid>/mem)."""
    aux = parse_auxv(_read(f"{proc}/{pid}/auxv", "rb"))
    addr = aux.get(AT_RANDOM)
    if addr is None:
        return {"addr": None, "hex": None}
    with open(f"{proc}/{pid}/mem", "rb") as fh:
        fh.seek(addr)
        raw = fh.read(AT_RANDOM_LEN)
    return {"addr": hex(addr), "hex": raw.hex()}


def process_facts(proc: str, pid: int) -> dict:
    """Everything recorded for one live process; ``alive`` False if it is gone or a zombie."""
    try:
        stat = parse_stat(_read(f"{proc}/{pid}/stat"))
    except (OSError, ValueError):
        return {"pid": pid, "alive": False}
    facts: dict = {"pid": pid, "alive": stat["state"] not in ("Z", "X"), **stat}
    try:
        facts["ppid_comm"] = parse_stat(_read(f"{proc}/{stat['ppid']}/stat"))["comm"]
    except (OSError, ValueError):
        facts["ppid_comm"] = None
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
        st = os.stat(f"{proc}/{pid}/exe")
        facts["exe"] = {"path": exe, "inode": st.st_ino, "dev": st.st_dev}
        personality = int(_read(f"{proc}/{pid}/personality").strip(), 16)
        facts["personality"] = hex(personality)
        facts["aslr_disabled"] = bool(personality & ADDR_NO_RANDOMIZE)
        facts["at_random"] = at_random(proc, pid)
        facts["layout"] = parse_maps_layout(_read(f"{proc}/{pid}/maps"), exe)
    except (OSError, ValueError) as exc:   # raced exit or no access: keep what we have
        facts["alive"] = False
        facts["error"] = f"{type(exc).__name__}: {exc}"
    return facts


def read_pid(piddir: str, name: str):
    try:
        return int(_read(os.path.join(piddir, name)).strip())
    except (OSError, ValueError):
        return None


# --- expectations + consistency -----------------------------------------------------------------


def expected_relations(cases: list[dict]) -> None:
    """Fill each member's ``expected_relation`` {member_id: forked|independent} in place.

    Members of one case relate as the case says; members of different cases are
    always independent (separate execs of the same binary).
    """
    members = [(c, m) for c in cases for m in c["members"]]
    for case, member in members:
        member["expected_relation"] = {
            other["member_id"]: (case["expected"] if other_case is case else "independent")
            for other_case, other in members if other is not member
        }


def _all_equal(values: list) -> bool:
    return len(values) > 1 and None not in values and len(set(values)) == 1


def consistency(case: dict) -> dict:
    """Self-checks a reader can trust: does the procfs truth match the case's claim?"""
    live = [m["facts"] for m in case["members"]
            if m["facts"].get("alive") and "at_random" in m["facts"]]
    rand = [f["at_random"]["hex"] for f in live]
    layouts = [json.dumps(f["layout"], sort_keys=True) for f in live]
    ppids = [f["ppid"] for f in live]
    forked = case["expected"] == "forked"
    checks = {
        "all_alive": len(live) == len(case["members"]),
        "same_exe_inode": _all_equal([(f["exe"]["dev"], f["exe"]["inode"]) for f in live]),
        "at_random_equal": _all_equal(rand),
        "at_random_all_distinct": len(rand) > 1 and None not in rand and len(set(rand)) == len(rand),
        "layout_equal": _all_equal(layouts),
        "aslr_disabled_all": bool(live) and all(f["aslr_disabled"] for f in live),
        "shared_ppid": _all_equal(ppids),
        "ppid_one_all": bool(live) and all(p == 1 for p in ppids),
    }
    want = {"all_alive": True, "same_exe_inode": True,
            "at_random_equal" if forked else "at_random_all_distinct": True,
            "aslr_disabled_all": not case["aslr"]}
    if not case["aslr"]:
        want["layout_equal"] = True
    checks["failed"] = sorted(k for k, v in want.items() if checks[k] != v)
    checks["ok"] = not checks["failed"]
    return checks


def collect(piddir: str, proc: str = "/proc", cases: list | None = None) -> dict:
    """The ``lineage_cases[]`` records for every case, with procfs ground truth."""
    out = []
    for spec in cases if cases is not None else CASES:
        case = {k: v for k, v in spec.items() if k not in ("members", "exited", "holder")}
        case["runtime"] = "c"
        case["at_random_bearing"] = True
        case["members"] = []
        for m in spec["members"]:
            pid = read_pid(piddir, m["pidfile"])
            facts = process_facts(proc, pid) if pid else {"pid": None, "alive": False}
            case["members"].append({"member_id": f"{spec['case']}.{m['role']}", "role": m["role"],
                                    "pid": pid, "facts": facts})
        case["exited"] = []
        for m in spec.get("exited", []):
            pid = read_pid(piddir, m["pidfile"])
            alive = bool(pid) and process_facts(proc, pid).get("alive", False)
            case["exited"].append({"role": m["role"], "pid": pid, "alive_at_collect": alive})
        if spec.get("holder"):
            hpid = read_pid(piddir, spec["holder"])
            case["holder"] = process_facts(proc, hpid) if hpid else None
        out.append(case)
    expected_relations(out)
    for case in out:
        case["consistency"] = consistency(case)
    return {"collected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "cases": out}


# --- starting the cases (guest only) ----------------------------------------------------------


def _alive(pid) -> bool:
    return bool(pid) and process_facts("/proc", pid).get("alive", False)


def _detached(argv: list[str]) -> subprocess.Popen:
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)


def start_commands(binary: str, piddir: str, arch: str) -> dict:
    """case -> list of (argv, wait_for_exit). Holders are bash shells that ``wait`` forever."""
    def p(name: str) -> str:
        return os.path.join(piddir, name)
    noaslr = ["setarch", arch, "-R", binary]
    l1 = (f"echo $$ > {p('L1.holder.pid')}; "
          f"{' '.join(noaslr)} idle {p('L1.a.pid')} & "
          f"{' '.join(noaslr)} idle {p('L1.b.pid')} & wait")
    l2 = (f"echo $$ > {p('L2.holder.pid')}; "
          f"{' '.join(noaslr)} fork 2 {p('L2')} & wait")
    return {
        "L1": [(["bash", "-c", l1], False)],
        "L2": [(["bash", "-c", l2], False)],
        "L3": [([binary, "orphan", "2", p("L3")], True)],
        "L4": [([binary, "daemon", p("L4.a.pid")], True), ([binary, "daemon", p("L4.b.pid")], True)],
    }


def _wait_pidfiles(piddir: str, names: list[str]) -> None:
    deadline = time.time() + PIDFILE_TIMEOUT_S
    while time.time() < deadline:
        if all(read_pid(piddir, n) for n in names):
            return
        time.sleep(0.5)
    raise SystemExit(f"timeout waiting for pidfiles {names} in {piddir}")


def start(binary: str, piddir: str) -> None:
    os.makedirs(piddir, exist_ok=True)
    commands = start_commands(binary, piddir, platform.machine())
    for spec in CASES:
        names = [m["pidfile"] for m in spec["members"]]
        if all(_alive(read_pid(piddir, n)) for n in names):
            print(f"{spec['case']}: already running")
            continue
        for name in names + [m["pidfile"] for m in spec.get("exited", [])]:
            if os.path.exists(os.path.join(piddir, name)):
                os.unlink(os.path.join(piddir, name))
        for argv, wait_exit in commands[spec["case"]]:
            proc = _detached(argv)
            if wait_exit:
                proc.wait(timeout=PIDFILE_TIMEOUT_S)
        _wait_pidfiles(piddir, names)
        print(f"{spec['case']}: started {[read_pid(piddir, n) for n in names]}")


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "start":
        start(argv[1], argv[2])
        return 0
    if len(argv) == 3 and argv[0] == "collect":
        doc = collect(argv[1])
        with open(argv[2], "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        bad = [c["case"] for c in doc["cases"] if not c["consistency"]["ok"]]
        print(f"lineage collect: {len(doc['cases'])} cases, inconsistent: {bad}")
        return 0
    sys.stderr.write(__doc__ or "")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
