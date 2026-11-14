"""vol3plugins/memdiver/sibling_diff.py (``memdiver.sibling_diff.SiblingDiff``), unit level.

A fake vol context (layers, kernel module, symbol table) and a fake producer stand in for
the image and :func:`memdiver.app.tools_sibling_diff.sibling_diff_result`; the real-image
runs (v2b/v2c, stock vol 2.27 and 2.28.2) are recorded in the R5 report.
"""
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import sibling_diff as SD  # noqa: E402


def _payload(comm="dropbear", pids=(11642, 11653)):
    members = [{"pid": p, "comm": comm, "view_path": "/views/%d.mdview" % p} for p in pids]
    region = {"rank": 1, "length": 32, "score": 0.91234, "taxonomy": "session_secret_candidate",
              "class_counts": {"key_candidate": 30, "pointer": 2},
              "propagation": [{"path": "mod:/usr/sbin/dropbear:0x28a00"}],
              "members": [{"pid": p, "va": 0x1000 + i, "share_class": "private_dirty"}
                          for i, p in enumerate(pids)]}
    long_term = dict(region, rank=1, taxonomy="per_process_long_term", propagation=None,
                     members=[{"pid": pids[0], "va": 0x9000}, {"pid": pids[1], "va": None}])
    return {"selector": {"comm": comm}, "group": {"index": 0, "shape": "forked"},
            "members": members, "regime": {"regime": "module_relative"},
            "num_candidates": 1, "timings": {"total_seconds": 1.0},
            "candidates": [region], "per_process_long_term": {"regions": [long_term]}}


class _Plugin(SD.SiblingDiff):
    """The plugin with a dict config and a fake context (no vol configuration tree)."""

    def __init__(self, config, context):  # noqa: D401 - no super(): no vol config tree
        self._cfg, self._ctx = config, context

    config = property(lambda self: self._cfg)
    context = property(lambda self: self._ctx)


def _context(image, isf):
    layers = {"kernel_layer": SimpleNamespace(dependencies=["memory_layer"], config={}),
              "memory_layer": SimpleNamespace(dependencies=["base_layer"], config={}),
              "base_layer": SimpleNamespace(dependencies=[], config={"location": image.as_uri()})}
    return SimpleNamespace(
        layers=layers,
        modules={"kernel": SimpleNamespace(layer_name="kernel_layer", symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={"isf_url": isf.as_uri()})})


@pytest.fixture()
def files(tmp_path):
    image, isf = tmp_path / "image.lime", tmp_path / "linux" / "k.json"
    isf.parent.mkdir()
    image.write_bytes(b"\0")
    isf.write_text("{}")
    return image, isf


@pytest.fixture()
def producer(monkeypatch):
    from memdiver.app import tools_image, tools_sibling_diff
    calls, exports = [], []

    def produce(image, **kwargs):
        calls.append(dict(kwargs, image=image))
        return SimpleNamespace(payload=_payload(kwargs.get("comm") or "dropbear"))

    def extract(view_path, out_path, share_pids=None):
        exports.append((view_path, out_path))
        return SimpleNamespace(payload={"output_path": out_path, "captured_bytes": 4096})

    monkeypatch.setattr(tools_sibling_diff, "sibling_diff_result", produce)
    monkeypatch.setattr(tools_image, "image_extract_process_result", extract)
    return calls, exports


def _rows(grid):
    rows = []
    grid.populate(lambda node, acc: rows.append(node.values), None)
    return rows


def _run(files, **config):
    image, isf = files
    return _Plugin(dict({"kernel": "kernel"}, **config), _context(image, isf)).run()


def test_rows_carry_group_member_va_classes_score_regime_path_taxonomy(files, producer):
    rows = _rows(_run(files, comm=["dropbear"]))
    assert [c for c, _t in SD.COLUMNS] == ["Rank", "Group", "Shape", "PID", "COMM", "VA",
                                           "Length", "Classes", "Score", "Regime", "Path",
                                           "Taxonomy"]
    first = rows[0]
    assert first[:5] == ["1", "dropbear:0", "forked", 11642, "dropbear"]
    assert int(first[5]) == 0x1000 and first[6] == 32
    assert first[7] == "key_candidate=30 pointer=2" and first[8] == 0.9123
    assert first[9:] == ["module_relative", "mod:/usr/sbin/dropbear:0x28a00",
                         "session_secret_candidate"]
    assert [r[3] for r in rows[:2]] == [11642, 11653]
    # the long-term pass follows; a member without a VA is not a row
    assert [(r[0], r[3], r[10], r[11]) for r in rows[2:]] == [
        ("L1", 11642, "-", "per_process_long_term")]


def test_image_and_isf_come_from_the_vol_context(files, producer):
    calls, _exports = producer
    _rows(_run(files, pid=[11642, 11653], top=5, frames="all", align_by="virtual_address"))
    (call,) = calls
    image, isf = files
    assert call["image"] == str(image) and call["isf"] == str(isf)
    assert call["pids"] == [11642, 11653] and call["comm"] is None
    assert (call["top"], call["frames"], call["align_by"]) == (5, "all", "virtual_address")


def test_several_comm_names_give_one_differential_each(files, producer):
    calls, _exports = producer
    rows = _rows(_run(files, comm=["dropbear", "sshd", "dropbear"], group=1))
    assert [(c["comm"], c["group"], c["pids"]) for c in calls] == [
        ("dropbear", 1, None), ("sshd", 1, None)]
    assert {r[1] for r in rows} == {"dropbear:0", "sshd:0"}


def test_export_msl_writes_one_file_per_member(files, producer, tmp_path):
    _calls, exports = producer
    out = tmp_path / "members"
    _rows(_run(files, comm=["dropbear"], export_msl=str(out)))
    assert exports == [("/views/11642.mdview", str(out / "dropbear.11642.msl")),
                       ("/views/11653.mdview", str(out / "dropbear.11653.msl"))]


def test_export_msl_classifies_each_member_within_its_group(files, producer, tmp_path,
                                                            monkeypatch):
    """R14: every exported member's share-class block is relative to the whole group."""
    from memdiver.app import tools_image
    shares = []

    def extract(view_path, out_path, share_pids=None):
        shares.append(share_pids)
        return SimpleNamespace(payload={"output_path": out_path, "captured_bytes": 4096})

    monkeypatch.setattr(tools_image, "image_extract_process_result", extract)
    _rows(_run(files, comm=["dropbear"], export_msl=str(tmp_path / "m")))
    assert shares == [[11642, 11653], [11642, 11653]]


def test_memdiver_missing_is_one_named_refusal_row(files, monkeypatch):
    monkeypatch.setitem(sys.modules, "memdiver.app.tools_sibling_diff", None)
    grid = _run(files, comm=["dropbear"])
    assert [c.name for c in grid.columns] == ["Status", "Code", "Detail"]
    (row,) = _rows(grid)
    assert row[:2] == ["refused", SD.MEMDIVER_MISSING]
    assert "pip install memdiver" in row[2] and "memdiver.page_sharing" in row[2]


def test_producer_capability_error_is_a_refusal_not_a_traceback(files, monkeypatch):
    from memdiver.app import tools_sibling_diff
    from memdiver.core.service_errors import CapabilityError

    def refuse(image, **kwargs):
        raise CapabilityError("2 sibling groups match", code="sibling_diff.ambiguous_group")

    monkeypatch.setattr(tools_sibling_diff, "sibling_diff_result", refuse)
    (row,) = _rows(_run(files, comm=["sshd"]))
    assert row[:2] == ["refused", "sibling_diff.ambiguous_group"]


def test_no_selector_and_non_file_image_are_refusals(files, producer, tmp_path):
    (row,) = _rows(_run(files))
    assert row[1] == "no_selector"
    context = _context(tmp_path / "missing.lime", files[1])
    (row,) = _rows(_Plugin({"kernel": "kernel", "comm": ["x"]}, context).run())
    assert row[1] == "image_not_a_file"


def test_file_path_of_urls():
    assert SD.file_path_of("file:///a%20b/c.lime") == "/a b/c.lime"
    assert SD.file_path_of("/plain/path") == "/plain/path"
    assert SD.file_path_of("https://example.invalid/x.json") is None
    assert SD.file_path_of(None) is None


def test_isf_outside_a_local_file_falls_back_to_the_cached_profile(files):
    image, _isf = files
    context = _context(image, _isf)
    context.symbol_space["st"].config["isf_url"] = "jar:file:///x.zip!/linux/k.json"
    assert SD.isf_location(context, "kernel") is None


def test_plugin_declares_the_documented_options():
    names = [r.name for r in SD.SiblingDiff.get_requirements()]
    assert names == ["kernel", "pid", "comm", "group", "include_parent", "frames", "top",
                     "align_by", "export_msl"]
    (comm,) = [r for r in SD.SiblingDiff.get_requirements() if r.name == "comm"]
    assert "--comm dropbear sshd" in comm.description
    assert "memdiver" not in {m.split(".")[0] for m in _module_level_imports()}


def _module_level_imports():
    import ast
    tree = ast.parse(open(SD.__file__, encoding="utf-8").read())
    for node in tree.body:
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            yield node.module
