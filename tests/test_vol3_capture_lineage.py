"""Capture v2c lineage edge cases in tools/vol3_capture/lineage (host-testable parts).

``lineage_gt.py``: /proc stat / auxv / maps parsing, per-process facts and the case
collector against a fixture ``/proc``, expected relations, consistency self-checks.
``gt_json.py lineage``: the ``lineage_cases[]`` fold and its gaps. ``lineage_idle.c``:
compiled and run on the host (fork / orphan / daemon modes).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import signal
import struct
import subprocess
import time
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(f"_vol3_capture_lineage_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


lg = _load(CAPTURE_DIR / "lineage" / "lineage_gt.py", "lineage_gt")
gt_json = _load(CAPTURE_DIR / "gt_json.py", "gt_json")

# --- parsing -----------------------------------------------------------------------------------


def _stat_line(pid, comm, state="S", ppid=1, pgid=None, sid=None, start=12345):
    rest = [state, ppid, pgid or pid, sid or pid] + [0] * 15 + [start] + [0] * 5
    return f"{pid} ({comm}) " + " ".join(str(x) for x in rest) + "\n"


def test_parse_stat_comm_with_spaces_and_parens():
    st = lg.parse_stat(_stat_line(42, "a (b) c", ppid=7, pgid=8, sid=9, start=777))
    assert st == {"pid": 42, "comm": "a (b) c", "state": "S", "ppid": 7, "pgid": 8,
                  "sid": 9, "starttime_ticks": 777}


def test_parse_auxv_stops_at_null_and_reads_at_random():
    data = struct.pack("<QQQQQQ", 6, 4096, lg.AT_RANDOM, 0x7FFE1234, 0, 0)
    assert lg.parse_auxv(data) == {6: 4096, lg.AT_RANDOM: 0x7FFE1234}


def test_parse_auxv_32bit_words():
    data = struct.pack("<IIII", lg.AT_RANDOM, 0xBFFF0000, 0, 0)
    assert lg.parse_auxv(data, word=4) == {lg.AT_RANDOM: 0xBFFF0000}


MAPS = """555555554000-555555555000 r--p 00000000 08:01 1234 /var/lib/x/lineage_idle
555555555000-555555556000 r-xp 00001000 08:01 1234 /var/lib/x/lineage_idle
555555559000-55555557a000 rw-p 00000000 00:00 0 [heap]
7ffff7d80000-7ffff7da8000 r--p 00000000 08:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6
7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0 [stack]
"""


def test_parse_maps_layout_first_exe_heap_stack():
    assert lg.parse_maps_layout(MAPS, "/var/lib/x/lineage_idle") == {
        "exe_base": "0x555555554000", "heap_start": "0x555555559000",
        "stack_start": "0x7ffffffde000"}


def test_parse_maps_layout_missing_entries_are_none():
    assert lg.parse_maps_layout("", "/bin/x") == {"exe_base": None, "heap_start": None,
                                                  "stack_start": None}

# --- fixture /proc -----------------------------------------------------------------------------


AT_ADDR = 0x1000


def _fake_proc(root: Path, exe: Path, pid: int, ppid: int, rand: bytes,
               personality: int = 0, state: str = "S", maps: str = MAPS):
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "stat").write_text(_stat_line(pid, "lineage_idle", state=state, ppid=ppid))
    (d / "auxv").write_bytes(struct.pack("<QQQQ", lg.AT_RANDOM, AT_ADDR, 0, 0))
    (d / "mem").write_bytes(b"\0" * AT_ADDR + rand + b"\0" * 16)
    (d / "personality").write_text(f"{personality:08x}\n")
    (d / "maps").write_text(maps.replace("/var/lib/x/lineage_idle", str(exe)))
    os.symlink(exe, d / "exe")


@pytest.fixture()
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    exe = tmp_path / "lineage_idle"
    exe.write_bytes(b"\x7fELF")
    init = root / "1"
    init.mkdir()
    (init / "stat").write_text(_stat_line(1, "systemd", ppid=0))
    return root, exe


def test_process_facts_reads_everything(proc):
    root, exe = proc
    _fake_proc(root, exe, 100, 1, bytes(range(16)), personality=lg.ADDR_NO_RANDOMIZE)
    f = lg.process_facts(str(root), 100)
    assert f["alive"] is True and f["ppid"] == 1 and f["ppid_comm"] == "systemd"
    assert f["exe"]["path"] == str(exe) and f["exe"]["inode"] == exe.stat().st_ino
    assert f["at_random"] == {"addr": hex(AT_ADDR), "hex": bytes(range(16)).hex()}
    assert f["aslr_disabled"] is True and f["personality"] == "0x40000"
    assert f["layout"]["heap_start"] == "0x555555559000"


def test_process_facts_missing_and_zombie(proc):
    root, exe = proc
    assert lg.process_facts(str(root), 999) == {"pid": 999, "alive": False}
    _fake_proc(root, exe, 101, 1, b"\1" * 16, state="Z")
    assert lg.process_facts(str(root), 101)["alive"] is False


def _write_pids(piddir: Path, mapping: dict):
    piddir.mkdir(exist_ok=True)
    for name, pid in mapping.items():
        (piddir / name).write_text(f"{pid}\n")


def test_collect_all_four_cases_consistent(proc, tmp_path):
    root, exe = proc
    noaslr = lg.ADDR_NO_RANDOMIZE
    other_layout = MAPS.replace("555555559000", "5f0000001000")
    # L1: shared ppid (holder 200), same layout, distinct AT_RANDOM -> independent
    _fake_proc(root, exe, 200, 1, b"\0" * 16)
    _fake_proc(root, exe, 201, 200, b"\x11" * 16, noaslr)
    _fake_proc(root, exe, 202, 200, b"\x22" * 16, noaslr)
    # L2: parent + 2 forked children, all share AT_RANDOM -> forked
    _fake_proc(root, exe, 210, 1, b"\0" * 16)
    for pid, ppid in ((211, 210), (212, 211), (213, 211)):
        _fake_proc(root, exe, pid, ppid, b"\x33" * 16, noaslr)
    # L3: two reparented forked children (same AT_RANDOM); parent 220 gone
    _fake_proc(root, exe, 221, 1, b"\x44" * 16)
    _fake_proc(root, exe, 222, 1, b"\x44" * 16)
    # L4: two reparented independent daemons (different layout + AT_RANDOM)
    _fake_proc(root, exe, 231, 1, b"\x55" * 16)
    _fake_proc(root, exe, 232, 1, b"\x66" * 16, maps=other_layout)
    piddir = tmp_path / "pids"
    _write_pids(piddir, {"L1.holder.pid": 200, "L1.a.pid": 201, "L1.b.pid": 202,
                         "L2.holder.pid": 210, "L2.parent.pid": 211, "L2.child1.pid": 212,
                         "L2.child2.pid": 213, "L3.parent.pid": 220, "L3.child1.pid": 221,
                         "L3.child2.pid": 222, "L4.a.pid": 231, "L4.b.pid": 232})
    doc = lg.collect(str(piddir), str(root))
    cases = {c["case"]: c for c in doc["cases"]}
    assert set(cases) == {"L1", "L2", "L3", "L4"}
    for case in cases.values():
        assert case["consistency"]["ok"], (case["case"], case["consistency"])
    assert cases["L1"]["consistency"]["shared_ppid"] is True
    assert cases["L1"]["holder"]["pid"] == 200
    assert cases["L3"]["consistency"]["ppid_one_all"] is True
    assert cases["L3"]["exited"] == [{"role": "parent", "pid": 220, "alive_at_collect": False}]
    l2_parent = cases["L2"]["members"][0]
    assert l2_parent["expected_relation"]["L2.child1"] == "forked"
    assert l2_parent["expected_relation"]["L1.a"] == "independent"
    assert cases["L1"]["members"][0]["expected_relation"]["L1.b"] == "independent"
    assert len(l2_parent["expected_relation"]) == 8   # 9 members, minus itself
    assert gt_json.lineage_gaps(doc) == []


def test_consistency_flags_contradicting_truth(proc, tmp_path):
    root, exe = proc
    # "forked" L3 children with different AT_RANDOM: the truth contradicts the claim
    _fake_proc(root, exe, 221, 1, b"\x44" * 16)
    _fake_proc(root, exe, 222, 1, b"\x45" * 16)
    piddir = tmp_path / "pids"
    _write_pids(piddir, {"L3.child1.pid": 221, "L3.child2.pid": 222})
    doc = lg.collect(str(piddir), str(root), cases=[lg.CASES[2]])
    checks = doc["cases"][0]["consistency"]
    assert checks["ok"] is False and checks["failed"] == ["at_random_equal"]
    gaps = gt_json.lineage_gaps(doc)
    assert gaps == [{"item": "lineage:L3", "reason": "consistency failed: ['at_random_equal']"}]


def test_collect_dead_member_fails_all_alive(proc, tmp_path):
    root, exe = proc
    _fake_proc(root, exe, 231, 1, b"\x55" * 16)
    piddir = tmp_path / "pids"
    _write_pids(piddir, {"L4.a.pid": 231})   # L4.b never wrote its pidfile
    doc = lg.collect(str(piddir), str(root), cases=[lg.CASES[3]])
    case = doc["cases"][0]
    assert case["members"][1]["pid"] is None
    assert "all_alive" in case["consistency"]["failed"]


def test_gt_json_lineage_fold(tmp_path):
    collected = {"cases": [{"case": "L1", "consistency": {"ok": True, "failed": []}},
                           {"case": "L4", "consistency": {"ok": False, "failed": ["all_alive"]}}]}
    cpath, frags, out = tmp_path / "c.json", tmp_path / "frags.jsonl", tmp_path / "s.json"
    cpath.write_text(json.dumps(collected))
    gt_json.cmd_lineage(str(frags), str(cpath))
    gt_json.cmd_finalize(str(frags), str(out), "x86_64")
    doc = json.loads(out.read_text())
    assert [c["case"] for c in doc["lineage_cases"]] == ["L1", "L4"]
    assert doc["gaps"] == [{"item": "lineage:L4", "reason": "consistency failed: ['all_alive']"}]


def test_finalize_without_lineage_has_no_section(tmp_path):
    out = tmp_path / "s.json"
    gt_json.cmd_finalize(str(tmp_path / "none.jsonl"), str(out), "x86_64")
    assert "lineage_cases" not in json.loads(out.read_text())   # older captures unchanged


def test_start_commands_shape():
    cmds = lg.start_commands("/b/lineage_idle", "/p", "x86_64")
    l1 = cmds["L1"][0][0][2]
    assert l1.count("setarch x86_64 -R /b/lineage_idle idle") == 2 and l1.endswith("wait")
    assert "setarch x86_64 -R /b/lineage_idle fork 2 /p/L2" in cmds["L2"][0][0][2]
    assert cmds["L3"] == [(["/b/lineage_idle", "orphan", "2", "/p/L3"], True)]
    assert [argv[1] for argv, _ in cmds["L4"]] == ["daemon", "daemon"]


def test_main_usage_returns_2(capsys):
    assert lg.main([]) == 2

# --- stage script --------------------------------------------------------------------------


def test_stage_script_flag_default_off_and_syntax():
    text = (CAPTURE_DIR / "secrets_stage.sh").read_text()
    assert "LINEAGE=0" in text and "--lineage-cases) LINEAGE=1" in text
    assert "if (( LINEAGE )); then run_item lineage item_lineage; fi" in text
    assert "if (( LINEAGE )); then run_item lineage_collect item_lineage_collect; fi" in text
    subprocess.run(["bash", "-n", str(CAPTURE_DIR / "secrets_stage.sh")], check=True)

# --- the C helper, for real --------------------------------------------------------------------


@pytest.fixture(scope="module")
def helper(tmp_path_factory):
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("lineage_bin") / "lineage_idle"
    subprocess.run([cc, "-O0", "-o", str(out), str(CAPTURE_DIR / "lineage" / "lineage_idle.c")],
                   check=True)
    return str(out)


def _pid(path: Path, timeout: float = 10.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return int(path.read_text())
        time.sleep(0.05)
    raise AssertionError(f"no pidfile {path}")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _kill(*pids: int):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_helper_usage_errors(helper):
    assert subprocess.run([helper], capture_output=True).returncode == 2
    assert subprocess.run([helper, "fork", "0", "/x"], capture_output=True).returncode == 2


def test_helper_orphan_parent_exits_children_survive(helper, tmp_path):
    prefix = tmp_path / "L3"
    rc = subprocess.run([helper, "orphan", "2", str(prefix)], timeout=20).returncode
    assert rc == 0
    parent = _pid(Path(f"{prefix}.parent.pid"))
    kids = [_pid(Path(f"{prefix}.child{i}.pid")) for i in (1, 2)]
    try:
        assert all(_alive(k) for k in kids) and parent not in kids
    finally:
        _kill(*kids)


def test_helper_daemon_child_survives_launcher(helper, tmp_path):
    pidfile = tmp_path / "L4.a.pid"
    launcher = subprocess.run([helper, "daemon", str(pidfile)], timeout=20)
    assert launcher.returncode == 0
    child = _pid(pidfile)
    try:
        assert _alive(child)
    finally:
        _kill(child)


def test_helper_fork_parent_and_children_idle(helper, tmp_path):
    prefix = tmp_path / "L2"
    proc = subprocess.Popen([helper, "fork", "2", str(prefix)])
    try:
        kids = [_pid(Path(f"{prefix}.child{i}.pid")) for i in (1, 2)]
        assert _pid(Path(f"{prefix}.parent.pid")) == proc.pid
        assert proc.poll() is None and all(_alive(k) for k in kids)
    finally:
        _kill(proc.pid, *[_pid(Path(f"{prefix}.child{i}.pid")) for i in (1, 2)])
        proc.wait(timeout=5)
