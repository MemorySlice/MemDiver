"""The Windows image path of the sibling differential / ``vol3 discover --image``.

A Windows kernel ISF used to reach the Linux-only profile loader and fail with a raw
``ValueError: Symbol type not in kernel_isf_probe SymbolTable``. These tests pin: the ISF OS
sniffer, the vol ``-s`` layout of a Windows ISF, the dispatch in ``sibling_diff_result``
(Windows -> slices, Linux unchanged), the Windows payload shape discovery consumes, and the
named ``profile_os_mismatch`` refusal. Synthetic ISFs and a fake consensus; no corpus, no vol.
"""

import json
import lzma
from types import SimpleNamespace

import pytest

from memdiver.app import tools_sibling_diff as T
from memdiver.app import windows_sibling_diff as W
from memdiver.core.image import context as C
from memdiver.core.image import isf_os
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.consensus_propagation import PROPAGATION_UNAVAILABLE

from .test_sibling_diff_producer import SECRET, LENGTH, FakeConsensus, _va

GUID = "F57E740B088E5056E8AF0772F1CC5BEB"
WINDOWS_META = {"format": "6.1.0", "windows": {"pdb": {
    "GUID": GUID, "age": 1, "database": "ntkrnlmp.pdb", "machine_type": 34404}}}
LINUX_META = {"format": "6.2.0", "linux": {"symbols": [{"kind": "symtab"}]}}


def _isf(path, metadata, padding=0):
    """A sorted-key ISF; *padding* base types push ``metadata`` past the first chunks."""
    body = {"base_types": {f"t{i}": {"kind": "int", "size": 4} for i in range(padding)},
            "enums": {}, "metadata": metadata, "symbols": {}, "user_types": {}}
    text = json.dumps(body, indent=2, sort_keys=True).encode()
    if path.name.endswith(".xz"):
        path.write_bytes(lzma.compress(text))
    else:
        path.write_bytes(text)
    return path


@pytest.fixture
def windows_isf(tmp_path):
    return _isf(tmp_path / f"{GUID}-1.json.xz", WINDOWS_META, padding=40_000)


@pytest.fixture
def linux_isf(tmp_path):
    return _isf(tmp_path / "vmlinux.isf.json", LINUX_META)


# --- the ISF sniffer ------------------------------------------------------------------------

def test_isf_os_family_reads_metadata_past_the_first_chunk(windows_isf, linux_isf):
    assert windows_isf.stat().st_size > 0
    assert isf_os.isf_os_family(windows_isf) == "windows"
    assert isf_os.is_windows_isf(windows_isf)
    assert isf_os.isf_os_family(linux_isf) == "linux"
    assert not isf_os.is_windows_isf(linux_isf) and not isf_os.is_windows_isf(None)


def test_isf_os_family_unknown_for_no_metadata_or_garbage(tmp_path):
    assert isf_os.isf_os_family(_isf(tmp_path / "bare.json", {"format": "6.0.0"})) is None
    junk = tmp_path / "junk.json.xz"
    junk.write_bytes(b"not xz at all")
    assert isf_os.isf_os_family(junk) is None
    assert isf_os.isf_os_family(tmp_path / "missing.json") is None


def test_compact_json_metadata_is_found(tmp_path):
    path = tmp_path / "compact.json"
    path.write_text(json.dumps({"metadata": WINDOWS_META}, separators=(",", ":")))
    assert isf_os.windows_pdb_identity(path) == {"database": "ntkrnlmp.pdb", "GUID": GUID,
                                                 "age": 1}


def test_isf_metadata_is_cached_per_file_version(tmp_path, monkeypatch):
    path = _isf(tmp_path / "nt.json", WINDOWS_META)
    opened = []
    real_open = isf_os._open
    monkeypatch.setattr(isf_os, "_open", lambda p: opened.append(p) or real_open(p))
    first = isf_os.isf_metadata(path)
    first["windows"] = "mutated by a caller"
    assert isf_os.isf_os_family(path) == "windows" and len(opened) == 1
    _isf(path, LINUX_META, padding=3)                      # a new version: size differs
    assert isf_os.isf_os_family(path) == "linux" and len(opened) == 2


def test_windows_symbol_dir_uses_the_pdb_lookup_layout(windows_isf, linux_isf, tmp_path):
    work = isf_os.windows_symbol_dir(windows_isf, tmp_path / "sym")
    link = work / "windows" / "ntkrnlmp.pdb" / f"{GUID}-1.json.xz"
    assert link.exists() and link.resolve() == windows_isf.resolve()
    assert isf_os.windows_symbol_dir(windows_isf, tmp_path / "sym") == work   # idempotent
    with pytest.raises(ValueError, match="not a Windows kernel ISF"):
        isf_os.windows_symbol_dir(linux_isf, tmp_path / "sym2")


# --- extract plumbing (pure) ----------------------------------------------------------------

def test_extract_args_prefer_pids_over_comm(tmp_path):
    assert W.extract_args("ssh.exe", None, tmp_path) == ["--comm", "ssh.exe",
                                                         "--out-dir", str(tmp_path)]
    assert W.extract_args("ssh.exe", [9212, 796], tmp_path)[:3] == ["--pid", "9212", "796"]
    assert W.extract_args("ssh.exe", None, tmp_path, threads=True)[-1] == "--threads"


def test_written_slices_sorted_by_pid_with_refusals():
    rows = [{"Status": "written", "PID": 9212, "COMM": "ssh.exe", "Path": "/s/b.msl"},
            {"Status": "refused", "Code": "extract_failed", "Detail": "pid 1 unreadable"},
            {"Status": "written", "PID": 796, "COMM": "ssh.exe", "Path": "/s/a.msl"}]
    written, refused = W.written_slices(rows)
    assert [m["pid"] for m in written] == [796, 9212] and written[0]["path"] == "/s/a.msl"
    assert refused == ["extract_failed: pid 1 unreadable"]


# --- dispatch -------------------------------------------------------------------------------

def test_windows_isf_routes_to_the_slice_path(monkeypatch, tmp_path, windows_isf):
    image = tmp_path / "win.raw"
    image.write_bytes(b"\0" * 64)
    seen = {}

    def fake(img, isf, **kw):
        seen.update(image=img, isf=isf, **kw)
        return "windows-result"
    monkeypatch.setattr(W, "windows_sibling_diff_result", fake)
    monkeypatch.setattr(T, "_profiled_context", lambda *a: pytest.fail("Linux path taken"))
    out = T.sibling_diff_result(str(image), isf=str(windows_isf), comm="ssh.exe")
    assert out == "windows-result"
    assert seen["isf"] == windows_isf.resolve() and seen["comm"] == "ssh.exe"


def test_linux_isf_keeps_the_linux_path(monkeypatch, tmp_path, linux_isf):
    image = tmp_path / "box.lime"
    image.write_bytes(b"\0" * 64)
    monkeypatch.setattr(W, "windows_sibling_diff_result",
                        lambda *a, **k: pytest.fail("Windows path taken"))

    class Linux(Exception):
        pass

    def linux(*_a):
        raise Linux()
    monkeypatch.setattr(T, "_profiled_context", linux)
    with pytest.raises(Linux):
        T.sibling_diff_result(str(image), isf=str(linux_isf), comm="sshd")
    with pytest.raises(Linux):   # no ISF: the cached-profile Linux path as before
        T.sibling_diff_result(str(image), comm="sshd")


# --- the Windows producer -------------------------------------------------------------------

PIDS = [796, 5996, 6128, 9212]


@pytest.fixture
def windows_run(monkeypatch, tmp_path, windows_isf):
    image = tmp_path / "win10_x64.raw"
    image.write_bytes(b"\0" * 64)
    calls = {"build": []}

    def extract(img, isf, comm, pids, out_dir, symbol_dirs=(), threads=False):
        calls["extract"] = (img, isf, comm, pids, out_dir, list(symbol_dirs))
        calls["threads"] = threads
        members = [{"pid": p, "comm": "ssh.exe", "path": str(out_dir / f"ssh.exe.{p}.msl")}
                   for p in calls.get("pids", PIDS)]
        return members, calls.get("refused", [])
    monkeypatch.setattr(W, "extract_windows_slices", extract)

    def build(paths, regime, frames, propagate):
        calls["build"].append((list(paths), regime, frames, propagate))
        if propagate and calls.get("refusal"):
            raise calls["refusal"]
        return FakeConsensus(len(paths))
    monkeypatch.setattr(T, "_build", build)
    return image, windows_isf, calls


def test_windows_payload_has_the_shape_discovery_reads(windows_run, tmp_path):
    image, isf, calls = windows_run
    out = W.windows_sibling_diff_result(image, isf, comm="ssh.exe",
                                        case_dir=str(tmp_path / "case"),
                                        symbol_dirs=["/syms"]).payload
    slices = calls["extract"][4]
    assert slices.parent == tmp_path / "case" / "views" / "windows"
    assert calls["extract"][5] == ["/syms"]
    assert calls["build"] == [([str(slices / f"ssh.exe.{p}.msl") for p in PIDS], "auto",
                               "all", True)]
    assert [m["pid"] for m in out["members"]] == PIDS
    assert all(m["view_path"].endswith(".msl") and m["comm"] == "ssh.exe"
               for m in out["members"])
    assert out["os"] == "windows" and out["capture_id"] is None and out["frames"] == "all"
    assert out["propagate"] is True and out["propagate_effective"] is True
    assert calls["threads"] is False and out["warnings"] == []
    top = out["candidates"][0]
    assert SECRET <= top["slab_offset"] < SECRET + LENGTH
    assert [m["pid"] for m in top["members"]] == PIDS
    assert [m["va"] for m in top["members"]] == [_va(i, top["slab_offset"]) for i in range(4)]
    json.dumps(out)


def test_windows_propagation_skipped_when_slices_cannot_propagate(windows_run, tmp_path):
    image, isf, calls = windows_run
    calls["refusal"] = CapabilityError("native .msl", code=PROPAGATION_UNAVAILABLE)
    out = W.windows_sibling_diff_result(image, isf, pids=PIDS, threads=True,
                                        case_dir=str(tmp_path / "c")).payload
    assert [b[3] for b in calls["build"]] == [True, False]
    assert out["propagate"] is True and out["propagate_effective"] is False
    [warning] = out["warnings"]
    assert warning["code"] == T.PROPAGATION_SKIPPED
    assert warning["details"] == {"cause": PROPAGATION_UNAVAILABLE, "align_by": "auto"}
    assert out["group"]["identity_kind"] == "pids" and calls["threads"] is True


def test_windows_other_build_refusals_are_raised(windows_run, tmp_path):
    image, isf, calls = windows_run
    calls["refusal"] = CapabilityError("no such regime", code="consensus.alignment_unavailable")
    with pytest.raises(CapabilityError) as err:
        W.windows_sibling_diff_result(image, isf, comm="ssh.exe", case_dir=str(tmp_path / "c"))
    assert err.value.code == "consensus.alignment_unavailable"
    assert [b[3] for b in calls["build"]] == [True]


def test_windows_refuses_group_index_and_too_few_members(windows_run, tmp_path):
    image, isf, calls = windows_run
    with pytest.raises(CapabilityError) as err:
        W.windows_sibling_diff_result(image, isf, group=0)
    assert err.value.code == W.GROUP_NEEDS_LINUX
    calls["pids"], calls["refused"] = [796], ["extract_failed: pid 9212 unreadable"]
    with pytest.raises(CapabilityError) as err:
        W.windows_sibling_diff_result(image, isf, comm="ssh.exe", case_dir=str(tmp_path / "c"))
    assert err.value.code == W.TOO_FEW_MEMBERS and "pid 9212" in err.value.message


def test_include_parent_is_a_warning_on_windows(windows_run, tmp_path):
    image, isf, _calls = windows_run
    out = W.windows_sibling_diff_result(image, isf, comm="ssh.exe", include_parent=True,
                                        case_dir=str(tmp_path / "c")).payload
    assert [w["code"] for w in out["warnings"]] == ["sibling_diff.include_parent_needs_linux"]


def test_discover_builds_members_from_the_windows_payload(windows_run, tmp_path):
    from memdiver.app.tools_discover import _image_differential
    image, isf, _calls = windows_run
    diff = _image_differential(str(image), {"isf": str(isf), "comm": "ssh.exe", "pids": None,
                                            "group": None, "include_parent": False},
                               {"top": 50, "align_by": "auto", "propagate": True,
                                "case_dir": str(tmp_path / "case")})
    assert [m.pid for m in diff.members] == PIDS
    assert all(m.path.endswith(".msl") and m.comm == "ssh.exe" for m in diff.members)
    assert diff.info["mode"] == "image" and diff.rows["candidates"]


def test_vol_failure_is_a_named_refusal(monkeypatch, tmp_path, windows_isf):
    from memdiver.engine import vol3_subproc
    monkeypatch.setattr("memdiver.app.tools_vol3_dev.require_launcher",
                        lambda *a, **k: SimpleNamespace())
    monkeypatch.setattr(vol3_subproc, "run_vol", lambda launcher, spec, timeout: SimpleNamespace(
        returncode=1, stderr_tail="Unsatisfied requirement plugins.Extract.kernel", rows=[]))
    out_dir = tmp_path / "views" / "windows" / "run"
    out_dir.mkdir(parents=True)
    with pytest.raises(CapabilityError) as err:
        W.extract_windows_slices(tmp_path / "win.raw", windows_isf, "ssh.exe", None, out_dir)
    assert err.value.code == W.EXTRACT_FAILED and "Unsatisfied" in err.value.message


# --- the named refusal of the Linux loader --------------------------------------------------

def test_windows_isf_in_the_linux_loader_is_a_named_refusal(windows_isf):
    err = C._profile_build_failed(
        ValueError("Symbol type not in kernel_isf_probe SymbolTable: file"), windows_isf)
    assert err.code == C.PROFILE_OS_MISMATCH and err.details["os"] == "windows"
    assert "windows kernel profile" in err.message and ".msl slices" in err.message


def test_linux_isf_load_failure_keeps_its_code(linux_isf):
    err = C._profile_build_failed(ValueError("boom"), linux_isf)
    assert err.code == "profile_build_failed"
