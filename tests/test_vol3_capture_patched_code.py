"""Capture v2d code-patch cases in tools/vol3_capture/patched_code (host-testable parts).

``patched_code_gt.py``: maps -> VMA / file offset, page facts and the per-role record
builder + self-checks against a fixture ``/proc``; ``gt_json.py patched-code``: the
``patched_code[]`` fold. ``secrets_stage.sh``: the ``--patched-code`` and ``--dm-aes192``
opt-in wiring. The C helpers are compiled and run only on Linux (they need
``PTRACE_SEIZE`` and a Linux ``/proc``).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"
PATCHED_DIR = CAPTURE_DIR / "patched_code"
STAGE_PATH = CAPTURE_DIR / "secrets_stage.sh"
STAGE = STAGE_PATH.read_text()


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(f"_vol3_capture_patched_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


pc = _load(PATCHED_DIR / "patched_code_gt.py", "patched_code_gt")
gt_json = _load(CAPTURE_DIR / "gt_json.py", "gt_json")

PAGE = 4096
TEXT_START = 0x401000           # low VAs keep the sparse fixture mem/pagemap small
PATCH_ME = TEXT_START               # page-aligned, file offset 0x1000
BP_TARGET = TEXT_START + PAGE       # page-aligned, file offset 0x2000
PRESENT, FILE_SHARED, EXCLUSIVE = 1 << 63, 1 << 61, 1 << 56
PFN_PAGECACHE_PATCH, PFN_PAGECACHE_BP = 0x1000, 0x1001

# --- pure helpers ------------------------------------------------------------------------------


def _maps(exe: str) -> str:
    return (f"00400000-00401000 r--p 00000000 08:01 1234 {exe}\n"
            f"00401000-00404000 r-xp 00001000 08:01 1234 {exe}\n"
            "00405000-00426000 rw-p 00000000 00:00 0 [heap]\n")


def test_vma_covering_returns_line_and_fields():
    vma = pc.vma_covering(_maps("/b/patch_target"), BP_TARGET + 3)
    assert vma["line"] == "00401000-00404000 r-xp 00001000 08:01 1234 /b/patch_target"
    assert (vma["start"], vma["perms"], vma["offset"], vma["dev"], vma["inode"]) == (
        TEXT_START, "r-xp", 0x1000, "08:01", 1234)
    assert pc.vma_covering(_maps("/b/x"), 0x10) is None


def test_file_offset_of_maps_va_through_vma():
    maps = _maps("/b/patch_target")
    assert pc.file_offset_of(pc.vma_covering(maps, PATCH_ME), PATCH_ME) == 0x1000
    assert pc.file_offset_of(pc.vma_covering(maps, BP_TARGET + 5), BP_TARGET + 5) == 0x2005
    assert pc.file_offset_of(pc.vma_covering(maps, 0x405000), 0x405000) is None
    assert pc.file_offset_of(None, PATCH_ME) is None


def test_differing_offsets_and_tracer_pid():
    assert pc.differing_offsets(b"\x01\x02\x03", b"\x01\xff\x03") == [1]
    assert pc.differing_offsets(None, b"") is None
    assert pc.parse_tracer_pid("Name:\tx\nTracerPid:\t4242\nUid:\t0\n") == 4242
    assert pc.parse_tracer_pid("Name:\tx\n") is None


def test_patch_spec_per_role():
    hook = pc.patch_spec("hook", {"patch_me": "0x10", "patch_len": 5, "patch_hex": "e9aabbccdd"},
                         None)
    assert hook == {"patched_va": "0x10", "patch_length": 5, "patch_bytes_hex": "e9aabbccdd",
                    "patch_kind": "inline-hook-branch"}
    int3 = pc.patch_spec("int3", {}, {"breakpoint_va": "0x20", "patch_len": 1, "patch_hex": "cc"})
    assert int3["patched_va"] == "0x20" and int3["patch_length"] == 1
    assert pc.patch_spec("control", {}, None)["patched_va"] is None


def test_file_page_resident_on_a_real_file(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(os.urandom(3 * PAGE))
    assert pc.file_page_resident(str(path), PAGE) in (True, False, None)
    assert pc.file_page_resident(str(tmp_path / "missing"), 0) is None

# --- fixture /proc -----------------------------------------------------------------------------


def _binary(tmp_path: Path) -> tuple[Path, bytes, bytes]:
    patch_orig = bytes(range(0x40, 0x50))
    bp_orig = bytes(range(0x60, 0x70))
    data = bytearray(4 * PAGE)
    data[0x1000:0x1010] = patch_orig
    data[0x2000:0x2010] = bp_orig
    path = tmp_path / "patch_target"
    path.write_bytes(bytes(data))
    return path, patch_orig, bp_orig


def _sparse_u64(path: Path, index: int, value: int) -> None:
    mode = "r+b" if path.exists() else "wb"
    with open(path, mode) as fh:
        fh.seek(index * 8)
        fh.write(struct.pack("<Q", value))


def _proc_process(root: Path, exe: Path, pid: int, mem: dict, pagemap: dict,
                  tracer: int = 0, state: str = "S"):
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "stat").write_text(f"{pid} (patch_target) {state} 1 {pid} {pid}" + " 0" * 30 + "\n")
    (d / "maps").write_text(_maps(str(exe)))
    (d / "status").write_text(f"Name:\tpatch_target\nTracerPid:\t{tracer}\n")
    (d / "smaps_rollup").write_text("00400000-7fff00000000 ---p 00000000 00:00 0 [rollup]\n"
                                    "Rss:                1024 kB\nAnonymous:            8 kB\n")
    os.symlink(exe, d / "exe")
    with open(d / "mem", "wb") as fh:
        for va, data in mem.items():
            fh.seek(va)
            fh.write(data)
    for va, entry in pagemap.items():
        _sparse_u64(d / "pagemap", va // PAGE, entry)


@pytest.fixture()
def world(tmp_path):
    """A fake /proc with the three roles + tracer, and the plan the start step writes."""
    root = tmp_path / "proc"
    root.mkdir()
    exe, patch_orig, bp_orig = _binary(tmp_path)
    for pfn, count, flags in ((PFN_PAGECACHE_PATCH, 2, 0x28), (PFN_PAGECACHE_BP, 2, 0x28),
                              (0x2000, 1, 0x5828), (0x2001, 1, 0x5828)):
        _sparse_u64(root / "kpagecount", pfn, count)
        _sparse_u64(root / "kpageflags", pfn, flags)
    jmp = bytes.fromhex("e9fb1f0000")
    file_pc, anon = PRESENT | FILE_SHARED, PRESENT | EXCLUSIVE
    _proc_process(root, exe, 100, {PATCH_ME: jmp + patch_orig[5:], BP_TARGET: bp_orig},
                  {PATCH_ME: anon | 0x2000, BP_TARGET: file_pc | PFN_PAGECACHE_BP})
    _proc_process(root, exe, 200, {PATCH_ME: patch_orig, BP_TARGET: b"\xcc" + bp_orig[1:]},
                  {PATCH_ME: file_pc | PFN_PAGECACHE_PATCH, BP_TARGET: anon | 0x2001},
                  tracer=201)
    _proc_process(root, exe, 201, {}, {})
    _proc_process(root, exe, 300, {PATCH_ME: patch_orig, BP_TARGET: bp_orig},
                  {PATCH_ME: file_pc | PFN_PAGECACHE_PATCH, BP_TARGET: file_pc | PFN_PAGECACHE_BP})
    addrs = {"patch_me": hex(PATCH_ME), "bp_target": hex(BP_TARGET)}
    plan = {"binary": str(exe), "tracer": "/b/patch_tracer", "roles": {
        "hook": {"pid": 100, "report": {"pid": 100, "mode": "hook", **addrs, "patched": True,
                                        "patch_len": 5, "patch_hex": jmp.hex()}},
        "int3": {"pid": 200, "report": {"pid": 200, "mode": "idle", **addrs},
                 "tracer": {"pid": 201, "report": {
                     "tracer_pid": 201, "target_pid": 200, "breakpoint_va": hex(BP_TARGET),
                     "original_word": "0x" + bp_orig[:8][::-1].hex(), "patch_len": 1,
                     "patched_word": "0x" + (b"\xcc" + bp_orig[1:8])[::-1].hex(),
                     "patch_hex": "cc"}}},
        "control": {"pid": 300, "report": {"pid": 300, "mode": "idle", **addrs}},
    }}
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / "plan.json").write_text(json.dumps(plan))
    return root, workdir, exe, patch_orig, bp_orig


def _resident(_path, _offset):
    return True


def _collect(world):
    root, workdir = world[0], world[1]
    doc = pc.collect(str(workdir), proc=str(root), resident_fn=_resident)
    return {r["role"]: r for r in doc["records"]}


def test_collect_records_all_roles_consistent(world):
    records = _collect(world)
    assert list(records) == ["hook", "int3", "control"]
    for role, record in records.items():
        assert record["consistency"]["ok"], (role, record["consistency"])


def test_hook_record_fields(world):
    _, _, exe, patch_orig, _ = world
    hook = _collect(world)["hook"]
    assert hook["pid"] == 100 and hook["comm"] == "patch_target" and hook["exe"] == str(exe)
    assert (hook["st_dev"], hook["st_ino"]) == (exe.stat().st_dev, exe.stat().st_ino)
    assert hook["patch_symbol"] == "patch_me" and hook["patch_va"] == hex(PATCH_ME)
    assert hook["page_va"] == hex(PATCH_ME) and hook["file_offset"] == 0x1000
    assert hook["vma"].endswith(f"r-xp 00001000 08:01 1234 {exe}")
    assert hook["original_bytes_hex"] == patch_orig.hex()
    assert hook["memory_bytes_hex"].startswith("e9fb1f0000")
    assert hook["differing_offsets"] == [0, 1, 2, 3, 4]
    assert hook["pfn"] == 0x2000 and hook["pagemap_flags"]["exclusive"] == 1
    assert hook["pagemap_flags"]["file_or_shared_anon"] == 0
    assert hook["kpagecount"] == 1 and hook["kpageflags"] == "0x5828"
    assert "ANON" in hook["kpageflags_names"]
    assert hook["page_cache_resident"] is True
    assert hook["page_cache_pfn"] == PFN_PAGECACHE_PATCH
    assert hook["page_cache_pfn_source"] == "control pid 300 pagemap"
    assert hook["patched_va"] == hex(PATCH_ME) and hook["patch_length"] == 5
    assert hook["smaps_rollup"]["Rss"] == 1024 and "Rss:" in hook["smaps_rollup_text"]
    assert hook["sites"]["bp_target"]["differing_offsets"] == []
    assert "tracer_pid" not in hook


def test_int3_and_control_records(world):
    records = _collect(world)
    int3, control = records["int3"], records["control"]
    assert int3["patch_symbol"] == "bp_target" and int3["file_offset"] == 0x2000
    assert int3["differing_offsets"] == [0] and int3["memory_bytes_hex"][:2] == "cc"
    assert int3["tracer_pid"] == 201 and int3["tracer_pid_from_status"] == 201
    assert int3["breakpoint_va"] == hex(BP_TARGET) and int3["patched_va"] == hex(BP_TARGET)
    assert int3["patch_length"] == 1 and int3["page_cache_pfn"] == PFN_PAGECACHE_BP
    assert control["patched_va"] is None and control["patch_length"] == 0
    assert control["pfn"] == PFN_PAGECACHE_PATCH == control["page_cache_pfn"]
    assert control["sites"]["bp_target"]["pfn"] == PFN_PAGECACHE_BP


def test_consistency_flags_unpatched_hook_and_dead_tracer(world):
    root, patch_orig, bp_orig = world[0], world[3], world[4]
    (root / "100" / "mem").unlink()
    with open(root / "100" / "mem", "wb") as fh:   # hook never landed
        fh.seek(PATCH_ME)
        fh.write(patch_orig)
        fh.seek(BP_TARGET)
        fh.write(bp_orig)
    (root / "201" / "stat").write_text("201 (patch_tracer) Z 1 1 1" + " 0" * 30 + "\n")
    records = _collect(world)
    assert records["hook"]["consistency"]["failed"] == ["site_patched"]
    assert records["int3"]["consistency"]["failed"] == ["tracer_attached"]
    collected = {"records": list(records.values())}
    assert [g["item"] for g in gt_json.patched_code_gaps(collected)] == [
        "patched_code:hook", "patched_code:int3"]


def test_dead_process_record(world):
    root = world[0]
    shutil.rmtree(root / "300")
    control = _collect(world)["control"]
    assert control["alive"] is False and control["sites"] == {}
    assert "alive" in control["consistency"]["failed"]


def test_gt_json_patched_code_fold_and_finalize(world, tmp_path):
    root, workdir = world[0], world[1]
    doc = pc.collect(str(workdir), proc=str(root), resident_fn=_resident)
    cpath, frags, out = tmp_path / "c.json", tmp_path / "f.jsonl", tmp_path / "s.json"
    cpath.write_text(json.dumps(doc))
    gt_json.COMMANDS["patched-code"](str(frags), str(cpath))
    gt_json.cmd_finalize(str(frags), str(out), "x86_64")
    final = json.loads(out.read_text())
    assert [r["role"] for r in final["patched_code"]] == ["hook", "int3", "control"]
    assert final["gaps"] == []


def test_main_usage_returns_2():
    assert pc.main([]) == 2

# --- stage script --------------------------------------------------------------------------------


def test_stage_script_syntax():
    subprocess.run(["bash", "-n", str(STAGE_PATH)], check=True)


def test_stage_patched_code_is_opt_in_and_ordered():
    assert "PATCHED_CODE=0" in STAGE and "--patched-code) PATCHED_CODE=1" in STAGE
    assert "if (( PATCHED_CODE )); then run_item patched_code item_patched_code; fi" in STAGE
    assert ("if (( PATCHED_CODE )); then run_item patched_code_collect "
            "item_patched_code_collect; fi") in STAGE
    main = STAGE[STAGE.index("main() {"):]
    assert main.index("item_patched_code;") > main.index("item_lineage;")
    assert main.index("item_patched_code_collect") > main.index("global_ground_truth")
    assert main.index("item_patched_code_collect") < main.index("    finalize")
    assert "gt patched-code" in STAGE and "patched-code" in gt_json.COMMANDS


def test_stage_dm_aes192_is_opt_in():
    assert "DM_AES192=0" in STAGE and "--dm-aes192) DM_AES192=1" in STAGE
    assert "if (( DM_AES192 )); then run_item luks2_x192 item_luks2_x192; fi" in STAGE
    assert "if (( DM_AES192 )); then run_item plain_x192 item_plain_x192; fi" in STAGE
    body = STAGE[STAGE.index("item_luks2_x192() {"):STAGE.index("ensure_veracrypt() {")]
    assert "--key-size 384" in body and "--keyslot-key-size 512" in body
    assert "--type plain" in body and "--sector-size 4096 --iv-large-sectors" in body
    assert body.count("ensure_random_key") == 2 and body.count(" 48\n") == 2
    assert body.count("record_dmcrypt gt_") == 2 and body.count("write_sample_files") == 2


def test_stage_help_documents_new_flags():
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    head = "\n".join(STAGE.splitlines()[:end])
    assert "--patched-code" in head and "--dm-aes192" in head
    assert "patched_code_collect" in head and "plain_x192" in head


def test_record_dmcrypt_splits_384_bit_xts_into_24_byte_halves(tmp_path):
    """Run the stage's own record_dmcrypt with dmsetup/gt stubbed: key_bytes 48, halves 24/24."""
    fn = STAGE[STAGE.index("record_dmcrypt() {"):STAGE.index("write_sample_files() {")]
    vk = bytes(range(48))
    (tmp_path / "vk").write_bytes(vk)
    script = f"""
set -euo pipefail
ART={tmp_path}; FRAGS={tmp_path}/frags
dmsetup() {{ echo "0 131072 crypt aes-xts-plain64 {vk.hex()} 0 7:3 0 3 allow_discards sector_size:4096 iv_large_sectors"; }}
gt() {{ printf '%s\\n' "$@" >> {tmp_path}/gt_calls; }}
hex_of() {{ od -An -v -tx1 "$1" | tr -d ' \\n'; }}
{fn}
record_dmcrypt gt_plain_x192 plain /dev/loop9 /img /mnt/x ext4 {tmp_path}/vk ""
"""
    subprocess.run(["bash", "-c", script], check=True)
    calls = (tmp_path / "gt_calls").read_text().splitlines()
    assert "key_bytes:=48" in calls
    halves = json.loads(next(c for c in calls if c.startswith("key_halves_hex:="))[16:])
    assert [len(bytes.fromhex(h)) for h in halves] == [24, 24]
    assert halves[0] + halves[1] == vk.hex()

# --- the C helpers, for real (Linux only) ----------------------------------------------------------

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"),
                                reason="needs Linux ptrace + /proc; compiled in Docker elsewhere")


@pytest.fixture(scope="module")
def helpers(tmp_path_factory):
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("patched_bin")
    bins = {}
    for name in ("patch_target", "patch_tracer"):
        bins[name] = str(out / name)
        subprocess.run([cc, "-O0", "-o", bins[name], str(PATCHED_DIR / f"{name}.c")], check=True)
    return bins


def _report(path: Path, timeout: float = 10.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return json.loads(path.read_text())
        time.sleep(0.05)
    raise AssertionError(f"no report {path}")


def _kill(*procs):
    for proc in procs:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=5)


@linux_only
def test_patch_target_usage(helpers):
    assert subprocess.run([helpers["patch_target"]], capture_output=True).returncode == 2
    assert subprocess.run([helpers["patch_target"], "bogus", "/x"],
                          capture_output=True).returncode == 2


@linux_only
def test_patch_target_hook_patches_own_text(helpers, tmp_path):
    hook = subprocess.Popen([helpers["patch_target"], "hook", str(tmp_path / "h.json")])
    idle = subprocess.Popen([helpers["patch_target"], "idle", str(tmp_path / "i.json")])
    try:
        rh, ri = _report(tmp_path / "h.json"), _report(tmp_path / "i.json")
        assert rh["pid"] == hook.pid and rh["patched"] is True and ri["patched"] is False
        for report in (rh, ri):
            assert int(report["patch_me"], 16) % PAGE == 0
            assert int(report["bp_target"], 16) % PAGE == 0
        with open(f"/proc/{hook.pid}/mem", "rb") as fh:
            fh.seek(int(rh["patch_me"], 16))
            assert fh.read(rh["patch_len"]).hex() == rh["patch_hex"]
        with open(f"/proc/{idle.pid}/mem", "rb") as fh:
            fh.seek(int(ri["patch_me"], 16))
            assert fh.read(16).hex() == ri["patch_me_orig_hex"]
    finally:
        _kill(hook, idle)


@linux_only
def test_patch_tracer_plants_int3_and_stays_attached(helpers, tmp_path):
    target = subprocess.Popen([helpers["patch_target"], "idle", str(tmp_path / "t.json")])
    report = _report(tmp_path / "t.json")
    tracer = subprocess.Popen([helpers["patch_tracer"], str(target.pid), report["bp_target"],
                               str(tmp_path / "tr.json")])
    try:
        try:
            tr = _report(tmp_path / "tr.json")
        except AssertionError:
            pytest.skip("ptrace not permitted here (Yama ptrace_scope / container seccomp)")
        assert tr["tracer_pid"] == tracer.pid and tr["breakpoint_va"] == report["bp_target"]
        status = Path(f"/proc/{target.pid}/status").read_text()
        assert pc.parse_tracer_pid(status) == tracer.pid
        with open(f"/proc/{target.pid}/mem", "rb") as fh:
            fh.seek(int(report["bp_target"], 16))
            assert fh.read(1) == b"\xcc"
        assert tracer.poll() is None and target.poll() is None
    finally:
        _kill(target)
        tracer.wait(timeout=5)
