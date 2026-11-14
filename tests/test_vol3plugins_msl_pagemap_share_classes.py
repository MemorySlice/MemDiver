"""R14: ``msl.pagemap`` with the ``memdiver.shareclass/1`` block, and without it.

With a verified block, each page-state run is split by frame share class and three columns
follow (``ShareClass``, ``FirstPFN``, ``ShareFlags``), identically through MemDiver's reader
and the slim one. Without the block the table keeps its nine columns. In a bare vol (no
MemDiver, no ``blake3``) a BLAKE3 segment cannot be verified, so the block is not shown;
a SHA-256 container needs only the standard library.
"""

import sys

import pytest

pytest.importorskip("volatility3")

from memdiver.msl.enums import HashAlgo  # noqa: E402
from memdiver.vol3plugins import msl_layer  # noqa: E402
from memdiver.vol3plugins.msl import pagemap  # noqa: E402
from tests.test_msl_share_classes import BASE_A, BASE_B, PAGE, _write  # noqa: E402
from tests.test_vol3plugins_msl_slim import run_plugin, run_with_both_readers  # noqa: E402

BASE_COLUMNS = ["Region", "UUID", "Start(V)", "End(V)", "State", "Pages", "Bytes",
                "Content", "Basis"]


@pytest.fixture(autouse=True)
def _fresh_layer_cache():
    yield
    msl_layer.close_slices()


def _columns(path):
    from tests.test_vol3plugins_msl_layer import _stack
    ctx, top = _stack(path)
    ctx.config["plugins.P.primary"] = top.name
    return [c.name for c in pagemap.PageMap(ctx, "plugins.P").run().columns]


def _slice(tmp_path, with_block, hash_algo=None):
    from memdiver.msl import writer as writer_mod
    path = tmp_path / ("with.msl" if with_block else "without.msl")
    if hash_algo is None:
        _write(path, with_block)
    else:
        with writer_mod.default_hash_algo(hash_algo):
            _write(path, with_block)
    return path


def test_block_adds_three_columns_and_splits_runs_by_class(tmp_path):
    path = _slice(tmp_path, True)
    assert _columns(path) == BASE_COLUMNS + ["ShareClass", "FirstPFN", "ShareFlags"]
    msl_layer.close_slices()
    with pytest.MonkeyPatch.context() as patch:
        full, slim, _f, _s = run_with_both_readers(pagemap.PageMap, path, patch)
    assert full == slim
    rows = [(r[2], r[3], r[4], r[5], r[9], r[10], r[11]) for r in full]
    assert rows == [
        (BASE_A, BASE_A + 2 * PAGE, "Captured", 2, "private_dirty", 100, "-"),
        (BASE_A + 2 * PAGE, BASE_A + 3 * PAGE, "Captured", 1, "private_dirty", 500, "-"),
        (BASE_A + 3 * PAGE, BASE_A + 4 * PAGE, "Captured", 1, "shared_lineage", 7,
         "smear_conflict"),
        (BASE_A + 4 * PAGE, BASE_A + 6 * PAGE, "NotResident", 2, "not_resident", "N/A", "-"),
        (BASE_B, BASE_B + PAGE, "Captured", 1, "private_clean", 9, "possibly_shared"),
        (BASE_B + PAGE, BASE_B + 2 * PAGE, "Captured", 1, "unclassified", "N/A", "-")]


def test_without_the_block_the_table_is_unchanged(tmp_path, monkeypatch):
    path = _slice(tmp_path, False)
    assert _columns(path) == BASE_COLUMNS
    msl_layer.close_slices()
    full, slim, _f, _s = run_with_both_readers(pagemap.PageMap, path, monkeypatch)
    assert full == slim and all(len(r) == 9 for r in full)


def _merged_state_runs(rows):
    """Adjacent rows of one region and state joined back into one page-state run."""
    runs = []
    for region, start, end, state in ((r[0], int(r[2]), int(r[3]), r[4]) for r in rows):
        if runs and runs[-1][0] == region and runs[-1][3] == state and runs[-1][2] == start:
            runs[-1] = (region, runs[-1][1], end, state)
        else:
            runs.append((region, start, end, state))
    return runs


def test_capture_rows_are_the_same_with_and_without_the_block(tmp_path):
    with_block = run_plugin(pagemap.PageMap, _slice(tmp_path, True))[0]
    msl_layer.close_slices()
    without = run_plugin(pagemap.PageMap, _slice(tmp_path, False))[0]
    assert _merged_state_runs(with_block) == _merged_state_runs(without)


def test_bare_vol_skips_an_unverifiable_blake3_segment(tmp_path, monkeypatch):
    path = _slice(tmp_path, True)
    monkeypatch.setitem(sys.modules, "memdiver", None)
    monkeypatch.setitem(sys.modules, "blake3", None)
    assert _columns(path) == BASE_COLUMNS


def test_bare_vol_shows_the_block_of_a_sha256_container(tmp_path, monkeypatch):
    path = _slice(tmp_path, True, HashAlgo.SHA256)
    full = run_plugin(pagemap.PageMap, path)[0]
    msl_layer.close_slices()
    monkeypatch.setitem(sys.modules, "memdiver", None)
    monkeypatch.setitem(sys.modules, "blake3", None)
    assert _columns(path) == BASE_COLUMNS + ["ShareClass", "FirstPFN", "ShareFlags"]
    msl_layer.close_slices()
    from tests.test_vol3plugins_msl_slim import plain_rows
    assert plain_rows(run_plugin(pagemap.PageMap, path)[0]) == plain_rows(full)
