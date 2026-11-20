"""vol3plugins/memdiver/discover.py (``memdiver.discover.Discover``), unit level.

A fake vol context and a fake ``discover_keys_result`` stand in for the image; the real
v2b Dropbear runs (vol 2.27.0 / 2.28.2) are recorded in the J6 report.
"""
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import discover as DI  # noqa: E402

KEY_BYTES = bytes(range(32))


def _member(pid, comm="dropbear", process_pid=None):
    key = {"va": 0x5000 + pid, "length": 32, "role": "ds:aes@r17+0/32", "chain": "ds:aes",
           "detail": "AES-256 schedule recomputes", "rank": 17, "sources": ["differential",
                                                                             "keyscan"],
           "key_kind": "enc", "key_id": "ab12cd34", "schedule_of": None,
           "fingerprint": "00010203/32"}
    schedule = dict(key, length=240, role="ds:aes@r17+0/240", schedule_of=key["role"])
    return {"pid": pid, "process_pid": process_pid, "comm": comm,
            "proven": [key, schedule], "path": "/views/%d.mdview" % pid}


def _payload(mode="image", comm="dropbear", synthesis=None, verdict="recovered"):
    members = ([_member(p, comm, p) for p in (11642, 11653)] if mode == "image"
               else [_member(i, None, None) for i in (0, 1)])
    diff = ({"mode": "image", "selector": {"comm": comm}, "group": {"index": 0}}
            if mode == "image" else {"mode": "dumps"})
    return {"differential": diff, "sources": ["differential", "keyscan"],
            "oracle": {"chains": ["ds:aes", "pr:ssh"]}, "members": members,
            "key_slots": [{"slot": "enc@r17+0/32"}], "verdict": verdict,
            "verdict_reason": "a key was proven", "synthesis": synthesis}


class _Plugin(DI.Discover):
    def __init__(self, config, context):  # noqa: D401 - no vol config tree
        self._cfg, self._ctx = config, context

    config = property(lambda self: self._cfg)
    context = property(lambda self: self._ctx)


def _context(first, isf, msl=False):
    layers = {"kl": SimpleNamespace(dependencies=["base"], config={},
                                    metadata={"msl": True} if msl else {}),
              "base": SimpleNamespace(dependencies=[], metadata={},
                                      config={"location": first.as_uri()})}
    return SimpleNamespace(
        layers=layers,
        modules={"kernel": SimpleNamespace(layer_name="kl", symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={"isf_url": isf.as_uri()})})


@pytest.fixture()
def env(tmp_path, monkeypatch):
    image, isf = tmp_path / "image.lime", tmp_path / "isf" / "k.isf.json"
    isf.parent.mkdir()
    image.write_bytes(b"\0")
    isf.write_text("{}")
    calls = []
    state = SimpleNamespace(payload=None, calls=calls, tmp=tmp_path, image=image, isf=isf)

    def produce(**kwargs):
        calls.append(kwargs)
        if state.payload is not None:
            return SimpleNamespace(payload=state.payload)
        mode = "dumps" if kwargs.get("dump_paths") else "image"
        return SimpleNamespace(payload=_payload(mode, kwargs.get("comm") or "dropbear"))

    from memdiver.app import tools_discover
    monkeypatch.setattr(tools_discover, "discover_keys_result", produce)
    return state


def _rows(env, msl=False, first=None, **config):
    context = _context(first or env.image, env.isf, msl)
    grid = _Plugin(dict({"kernel": "kernel", "primary": "kl"}, **config), context).run()
    rows = []
    grid.populate(lambda node, acc: rows.append(node.values) or True, None)
    return rows


def test_requirements_and_columns_pinned():
    reqs = {r.name: r for r in DI.Discover.get_requirements()}
    assert {"kernel", "primary", "pid", "comm", "group", "include_parent", "peer", "residue",
            "top", "budget", "synthesize_dir", "synth_name", "hold_out"} <= set(reqs)
    assert reqs["peer"].element_type is str
    assert [c for c, _t in DI.COLUMNS] == ["Row", "Status", "Group", "PID", "COMM", "VA",
                                           "Length", "Label", "Proven", "Oracle", "Rank",
                                           "Source", "Detail"]


def test_image_rows_keys_then_verdict(env):
    rows = _rows(env, comm=["dropbear"], residue=True)
    keys = [r for r in rows if r[0] == "key"]
    assert [(r[2], r[3], int(r[5]), r[6], r[7], r[8], r[10], r[11]) for r in keys] == [
        ("dropbear:0", 11642, 0x5000 + 11642, 32, "ds:aes@r17+0/32", True, "17",
         "differential+keyscan"),
        ("dropbear:0", 11653, 0x5000 + 11653, 32, "ds:aes@r17+0/32", True, "17",
         "differential+keyscan")]
    assert keys[0][9] == "ds:aes: AES-256 schedule recomputes"
    assert keys[0][12] == "enc key_id=ab12cd34"
    (verdict,) = [r for r in rows if r[0] == "verdict"]
    assert verdict[1] == "recovered" and verdict[8] is True and rows[-1] is verdict
    assert "2 key(s) in 2 member(s)" in verdict[12]
    (call,) = env.calls
    assert call["image_path"] == str(env.image) and call["isf"] == str(env.isf)
    assert call["comm"] == "dropbear" and call["residue"] is True
    assert "synthesize" not in call and "dump_paths" not in call


def test_no_key_bytes_in_any_row(env):
    rows = _rows(env, comm=["dropbear"])
    text = repr(rows)
    assert KEY_BYTES.hex()[:8] not in text and "00010203" not in text


def test_several_comm_names_one_discovery_each(env):
    rows = _rows(env, comm=["dropbear", "sshd"])
    assert [c["comm"] for c in env.calls] == ["dropbear", "sshd"]
    assert [r[2] for r in rows if r[0] == "verdict"] == ["dropbear:0", "sshd:0"]


def test_pid_selection_and_options_forwarded(env):
    _rows(env, pid=[11642, 11653], top=50, budget=0, hold_out=11642, include_parent=True)
    (call,) = env.calls
    assert call["pids"] == [11642, 11653] and call["top"] == 50 and call["budget_s"] == 0
    assert call["hold_out"] == 11642 and call["include_parent"] is True
    assert "residue" not in call   # no --residue: the producer's suggestion decides


@pytest.mark.parametrize("verdict", ["none_proven", "inconclusive"])
def test_verdict_row_without_keys(env, verdict):
    env.payload = dict(_payload(), verdict=verdict, members=[])
    rows = _rows(env, comm=["dropbear"])
    assert [(r[0], r[1], r[8]) for r in rows] == [("verdict", verdict, False)]


def test_msl_with_peers_is_dump_mode(env):
    first, peers = env.tmp / "a.msl", [env.tmp / "b.msl", env.tmp / "c.msl"]
    for p in [first] + peers:
        p.write_bytes(b"MSL")
    rows = _rows(env, msl=True, first=first, peer=[str(p) for p in peers])
    (call,) = env.calls
    assert call["dump_paths"] == [str(first)] + [str(p) for p in peers]
    assert "image_path" not in call
    assert {r[2] for r in rows} == {"dumps"} and rows[-1][0] == "verdict"


@pytest.mark.parametrize("peers,code", [([], "too_few_dumps"), (["missing.msl"], "peer_not_found")])
def test_msl_peer_refusals(env, peers, code):
    first = env.tmp / "a.msl"
    first.write_bytes(b"MSL")
    (row,) = _rows(env, msl=True, first=first, peer=peers)
    assert row[:2] == ("refused", code) or list(row[:2]) == ["refused", code]
    assert not env.calls


@pytest.mark.parametrize("config,code", [
    ({}, "no_selection"),
    ({"comm": ["dropbear"], "peer": ["b.msl"]}, "peer_needs_msl"),
])
def test_named_refusals_on_an_image(env, config, code):
    (row,) = _rows(env, **config)
    assert list(row[:2]) == ["refused", code] and not env.calls


def test_no_kernel_is_a_refusal(env):
    context = _context(env.image, env.isf)
    context.modules = {}
    grid = _Plugin({"kernel": "kernel", "primary": "kl", "comm": ["sshd"]}, context).run()
    rows = []
    grid.populate(lambda node, acc: rows.append(node.values) or True, None)
    assert [list(r[:2]) for r in rows] == [["refused", "no_kernel"]]


def test_producer_capability_error_is_a_row(env, monkeypatch):
    from memdiver.app import tools_discover
    from memdiver.core.service_errors import CapabilityError

    def refuse(**kwargs):
        raise CapabilityError("a differential needs >= 2 members", code="sibling_diff.too_few")
    monkeypatch.setattr(tools_discover, "discover_keys_result", refuse)
    (row,) = _rows(env, comm=["dropbear"])
    assert list(row[:3]) == ["refused", "sibling_diff.too_few", "dropbear"]


def test_memdiver_missing_is_a_row(env, monkeypatch):
    monkeypatch.setitem(sys.modules, "memdiver.app.tools_discover", None)
    (row,) = _rows(env, comm=["dropbear"])
    assert list(row[:2]) == ["refused", DI.MEMDIVER_MISSING]


# --- --synthesize-dir ----------------------------------------------------------------------

def _synthesis(plugin_dir, proven=True):
    return {"status": "done", "held_out": 11653, "learners": [11642, 11664],
            "labels": [{"label": "enc_1"}, {"label": "mac_1"}],
            "result": {"plugin_dir": str(plugin_dir), "proven": proven, "held_out_proven": 1}}


def _emitted(env, name=DI.DEFAULT_SYNTH_NAME):
    plugin_dir = env.tmp / (DI.SYNTH_TEMP_PREFIX + "x")
    plugin_dir.mkdir()
    (plugin_dir / ("%s.py" % name)).write_text("# synthesized\n")
    return plugin_dir


def test_synthesize_dir_writes_the_plugin_and_one_row(env):
    plugin_dir = _emitted(env)
    env.payload = _payload(synthesis=_synthesis(plugin_dir))
    out = env.tmp / "out"
    rows = _rows(env, comm=["dropbear"], synthesize_dir=str(out))
    target = out / ("%s.py" % DI.DEFAULT_SYNTH_NAME)
    assert target.read_text() == "# synthesized\n"
    (plugin,) = [r for r in rows if r[0] == "plugin"]
    assert list(plugin[:2]) == ["plugin", "written"] and plugin[7] == str(target)
    assert plugin[8] is True and "enc_1,mac_1" in plugin[12]
    assert not plugin_dir.exists()            # the temporary emission is cleaned up
    (call,) = env.calls
    assert call["synthesize"] is True and call["synth_name"] == DI.DEFAULT_SYNTH_NAME
    assert call["synth_options"] == {"symbol_dirs": [str(env.isf.parent)]}


def test_synthesize_dir_never_overwrites_and_skips_the_run(env):
    out = env.tmp / "out"
    out.mkdir()
    (out / "mine.py").write_text("keep")
    (row,) = _rows(env, comm=["dropbear"], synthesize_dir=str(out), synth_name="mine")
    assert list(row[:2]) == ["refused", "output_exists"]
    assert (out / "mine.py").read_text() == "keep" and not env.calls


def test_synthesize_dir_race_is_still_no_overwrite(env):
    plugin_dir = _emitted(env)
    out = env.tmp / "out"
    out.mkdir()
    target = out / ("%s.py" % DI.DEFAULT_SYNTH_NAME)
    env.payload = _payload(synthesis=_synthesis(plugin_dir))
    row = DI.synthesis_row(env.payload, str(out), DI.DEFAULT_SYNTH_NAME)
    assert row[1] == "written"
    other = _emitted(env)              # the first emission was cleaned up
    target.write_text("keep")
    env.payload = _payload(synthesis=_synthesis(other))
    row = DI.synthesis_row(env.payload, str(out), DI.DEFAULT_SYNTH_NAME)
    assert row[:2] == ("refused", "output_exists") and target.read_text() == "keep"


def test_synthesis_refusal_from_the_producer_is_the_plugin_row(env):
    env.payload = _payload(synthesis={"status": "refused", "code": "discover.too_few_learners",
                                      "reason": "1 member besides the held-out pid"})
    rows = _rows(env, comm=["dropbear"], synthesize_dir=str(env.tmp / "out"))
    (plugin,) = [r for r in rows if r[0] == "plugin"]
    assert list(plugin[:2]) == ["plugin", "discover.too_few_learners"] and plugin[8] is False
    assert not (env.tmp / "out").exists()


def test_synthesize_dir_needs_one_group(env):
    (row,) = _rows(env, comm=["dropbear", "sshd"], synthesize_dir=str(env.tmp / "out"))
    assert list(row[:2]) == ["refused", "synthesize_needs_one_group"] and not env.calls


# --- import rule --------------------------------------------------------------------------

def test_memdiver_imported_lazily():
    src = open(DI.__file__).read()
    head = src.split("class Discover")[0]
    assert "import memdiver" not in head and "from memdiver" not in head


def test_importing_the_module_does_not_import_memdiver(tmp_path):
    driver = (
        "import importlib.util, sys\n"
        "import volatility3.plugins\n"
        "volatility3.plugins.__path__ = [sys.argv[1]] + list(volatility3.plugins.__path__)\n"
        "import volatility3.plugins.memdiver.discover\n"
        "print(sorted(m for m in sys.modules if m.split('.')[0] == 'memdiver'))\n")
    plugins = os.path.dirname(os.path.dirname(os.path.abspath(DI.__file__)))
    proc = subprocess.run([sys.executable, "-I", "-c", driver, plugins], capture_output=True,
                          text=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip().splitlines()[-1] == "[]"
