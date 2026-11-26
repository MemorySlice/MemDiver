"""Check process extraction and group selection through the Volatility plugin.

Use a synthetic Volatility context and stub the MemDiver extraction
producers. The H1 report records the runs against acquired images.
"""
import hashlib
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import extract as EX  # noqa: E402
from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402


class _Plugin(EX.Extract):
    def __init__(self, config, context):  # noqa: D401 - no vol config tree
        self._cfg, self._ctx = config, context

    config = property(lambda self: self._cfg)
    context = property(lambda self: self._ctx)


def _task(pid, comm):
    return SimpleNamespace(pid=pid, comm=SimpleNamespace(cast=lambda *a, **k: comm))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    image = tmp_path / "image.lime"
    image.write_bytes(b"\0")
    layers = {"kl": SimpleNamespace(dependencies=["base"], config={}, metadata={}),
              "base": SimpleNamespace(dependencies=[], metadata={},
                                      config={"location": image.as_uri()})}
    context = SimpleNamespace(
        layers=layers,
        modules={"kernel": SimpleNamespace(layer_name="kl", symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={})})
    tasks = [_task(10, "sshd"), _task(20, "dropbear"), _task(30, "sshd")]
    monkeypatch.setattr(process_scope, "selected_tasks",
                        lambda ctx, k, pids=None, comms=None: [
                            t for t in tasks if t.pid in (pids or ()) or
                            t.comm.cast() in (comms or ())])
    calls = []

    def opener(image_path, view, pid, isf=None, out_path=None, **kw):
        calls.append(("open", pid, isf))
        return SimpleNamespace(payload={"view_path": out_path})

    def extractor(view_path, out_path, share_pids=None):
        calls.append(("extract", out_path, share_pids))
        with open(out_path, "wb") as handle:
            handle.write(b"msl-" + out_path.encode())
        return SimpleNamespace(payload={"regions_written": 7, "captured_bytes": 4096})

    from memdiver.app import tools_image
    monkeypatch.setattr(tools_image, "image_open_view_result", opener)
    monkeypatch.setattr(tools_image, "image_extract_process_result", extractor)
    return SimpleNamespace(context=context, calls=calls, tmp=tmp_path, layers=layers)


def _rows(env, **config):
    grid = _Plugin(dict({"kernel": "kernel"}, **config), env.context).run()
    rows = []
    grid.populate(lambda node, acc: rows.append(node.values) or True, None)
    return rows


def test_requirements_pinned():
    reqs = {r.name: r for r in EX.Extract.get_requirements()}
    assert {"kernel", "primary", "pid", "comm", "out", "out_dir", } <= set(reqs)
    assert [c for c, _t in EX.COLUMNS] == ["Status", "Code", "PID", "COMM", "Path", "Regions",
                                           "Bytes", "SHA256", "Detail"]
    assert all(reqs[n].optional for n in ("pid", "comm", "out", "out_dir"))


def test_out_writes_one_row_with_hash(env):
    target = env.tmp / "x.msl"
    (row,) = _rows(env, pid=[20], out=str(target))
    assert row[:5] == ["written", "-", 20, "dropbear", str(target)]
    assert row[5] == 7 and row[6] == target.stat().st_size
    assert row[7] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert ("extract", str(target), None) in env.calls  # no share-class group


def test_out_dir_names_files_comm_pid(env):
    rows = _rows(env, comm=["sshd"], out_dir=str(env.tmp / "d"))
    assert [(r[0], r[2], r[4].rsplit("/", 1)[1]) for r in rows] == [
        ("written", 10, "sshd.10.msl"), ("written", 30, "sshd.30.msl")]


def test_never_overwrites(env):
    target = env.tmp / "x.msl"
    target.write_bytes(b"keep")
    (row,) = _rows(env, pid=[10], out=str(target))
    assert row[:2] == ["refused", "output_exists"] and target.read_bytes() == b"keep"
    assert not env.calls


@pytest.mark.parametrize("config,code", [
    ({"out": "x.msl"}, "no_selection"),
    ({"pid": [999], "out": "x.msl"}, "pid_not_found"),
    ({"comm": ["sshd"], "out": "x.msl"}, "out_needs_one_process"),
    ({"pid": [10]}, "no_output"),
])
def test_named_refusals(env, config, code):
    rows = _rows(env, **config)
    assert [r[1] for r in rows] == [code] and rows[0][0] == "refused"
    assert not env.calls


def test_msl_input_is_refused(env):
    env.layers["kl"].metadata["msl"] = True
    (row,) = _rows(env, pid=[10], out=str(env.tmp / "x.msl"))
    assert row[1] == "input_is_msl"


def test_memdiver_missing_is_a_row(env, monkeypatch):
    monkeypatch.setitem(sys.modules, "memdiver.app.tools_image", None)
    (row,) = _rows(env, pid=[10], out=str(env.tmp / "x.msl"))
    assert row[:2] == ["refused", EX.MEMDIVER_MISSING]


def test_memdiver_imported_lazily():
    src = open(EX.__file__).read().split("class Extract")[0]
    assert "import memdiver" not in src and "from memdiver" not in src


# -- L1: --group passes share_pids (the sibling_diff --export-msl path) -------------------

def test_group_requirement_is_optional_and_off_by_default():
    reqs = {r.name: r for r in EX.Extract.get_requirements()}
    assert reqs["group"].optional and reqs["group"].default is False


def test_group_passes_every_selected_pid_as_share_pids(env):
    rows = _rows(env, comm=["sshd"], pid=[20], group=True, out_dir=str(env.tmp / "g"))
    assert [(r[0], r[2]) for r in rows] == [("written", 10), ("written", 20), ("written", 30)]
    shares = [c[2] for c in env.calls if c[0] == "extract"]
    assert shares == [[10, 20, 30]] * 3


def test_no_group_keeps_the_default_call(env):
    _rows(env, comm=["sshd"], out_dir=str(env.tmp / "d"))
    assert [c[2] for c in env.calls if c[0] == "extract"] == [None, None]


def test_group_with_one_process_is_refused(env):
    rows = _rows(env, pid=[10], group=True, out=str(env.tmp / "x.msl"))
    assert [r[1] for r in rows] == ["group_needs_two"] and not env.calls


def test_group_share_pids_helper():
    assert EX.group_share_pids([{"pid": 3}, {"pid": 1}], False) == (None, None)
    assert EX.group_share_pids([{"pid": 3}, {"pid": 1}], True) == ([3, 1], None)
