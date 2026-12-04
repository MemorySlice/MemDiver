"""The ``scudo_block`` locator of the v2 template, run under the real vol3 MSL stack.

The dumps are the synthetic runs of ``tests/test_emit_scudo_e2e.py`` (a real key
with its AES schedule, a decoy of the same signature, a freed block and an
off-grid header). Each test renders a hand-made recipe, so the template is pinned
apart from the learner:

* named mapping first, then every anonymous mapping, then the whole layer, each
  fallback announced, never silent; ``fallback: none`` scans nothing;
* ``max_blocks`` stops a site with a warning, never silently;
* the byte mask ranks (``StaticRatio``) and never removes a block;
* a target of another build or ABI gets a warning, not a refusal.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

import pytest

from tests.fixtures.generate_scudo_msl_fixtures import PRIMARY_NAME, vas_entry, write_scudo_msl
from tests.test_emit_scudo_e2e import (
    HEAP_0,
    PAGE,
    STATE_0,
    STRIDE,
    _heap_page,
    _state_page,
    decoy,
    real_key,
    write_large_app_run,
    write_runs,
)

pytest.importorskip("volatility3")

LABEL = "c3:o0:s40#0x0"


def _source(*, fallback: str = "anonymous", max_blocks: int = 1000,
            mask: Optional[str] = None, scope: Optional[Dict[str, Any]] = None,
            proof_mappings: Sequence[str] = ("[anon:cipher_state]",)) -> str:
    from memdiver.architect.vol3_recipe import render
    from memdiver.architect.vol3_recipe_scudo import ScudoSite, recipe_from_sites

    site = ScudoSite(class_id=3, origin=0, size=40,
                     keys=[{"label": LABEL, "offset": 0, "length": 32}],
                     chains={LABEL: ["aes"]}, proof_mappings=list(proof_mappings),
                     mask=mask)
    recipe = recipe_from_sites([site], name="scudo_tmpl", max_blocks=max_blocks,
                               provenance={"scope": scope or {"arch": "arm64"}})
    locator = recipe.locators[0]
    locator.params["fallback"] = fallback
    return render(recipe)


def _rows(source: str, dump: Path):
    from memdiver.app.pipeline.emit_scudo import run_plugin_on_msl

    return run_plugin_on_msl(source, dump)


def _verdicts(rows):
    return {row.key: row.proven for row in rows}


def _dump(tmp_path: Path, name: str, heap_name: Optional[str], run: int = 0) -> Path:
    """One run with the heap page under *heap_name* (``None``: no VAS map at all)."""
    from memdiver.msl.enums import ArchType, OSType

    heap, state = HEAP_0 + run * STRIDE, STATE_0 + run * STRIDE
    entries = None
    if heap_name is not None:
        entries = [vas_entry(heap, PAGE, heap_name), vas_entry(state, PAGE, "[anon:cipher_state]")]
    return write_scudo_msl(tmp_path / name, [(heap, _heap_page(run), {}),
                                             (state, _state_page(run), {})],
                           os_type=OSType.ANDROID, arch_type=ArchType.ARM64,
                           vas_entries=entries)


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    return write_runs(tmp_path_factory.mktemp("scudo_tmpl"))


def test_the_named_mapping_finds_both_blocks_and_proves_the_real_key(runs, caplog):
    with caplog.at_level(logging.WARNING):
        rows = _rows(_source(), Path(runs[0]))
    assert _verdicts(rows) == {real_key(0): "oracle:derived-state",
                               decoy(0)[:32]: "unverified"}
    assert all(row.labels == (LABEL,) for row in rows)
    assert "scanning" not in caplog.text


@pytest.mark.parametrize("heap_name, scope", [("[anon:libc_malloc]", "anonymous"),
                                              (None, "layer")])
def test_without_the_named_mapping_the_fallback_is_announced(tmp_path, caplog,
                                                             heap_name, scope):
    dump = _dump(tmp_path, f"fallback_{scope}.msl", heap_name)
    with caplog.at_level(logging.WARNING):
        rows = _rows(_source(), dump)
    assert _verdicts(rows) == {real_key(0): "oracle:derived-state",
                               decoy(0)[:32]: "unverified"}
    assert f"no mapping named ['{PRIMARY_NAME}']; scanning" in caplog.text


def test_fallback_none_scans_nothing_without_the_named_mapping(tmp_path, caplog):
    dump = _dump(tmp_path, "fallback_none.msl", "[anon:libc_malloc]")
    with caplog.at_level(logging.WARNING):
        assert _rows(_source(fallback="none"), dump) == []
    assert "scanning" in caplog.text


def test_max_blocks_stops_a_site_with_a_warning(runs, caplog):
    with caplog.at_level(logging.WARNING):
        rows = _rows(_source(max_blocks=1), Path(runs[0]))
    assert len({row.block for row in rows}) == 1
    assert "max_blocks=1" in caplog.text


def test_the_mask_ranks_and_never_removes_a_block(runs):
    # Literal bytes 32..39 = 0x01: the real key's block matches, the decoy's (zeros) not.
    mask = " ".join(["??"] * 32 + ["01"] * 8)
    rows = _rows(_source(mask=mask), Path(runs[0]))
    scores = {row.key: row.score for row in rows}
    assert scores == {real_key(0): 1.0, decoy(0)[:32]: 0.0}
    unmasked = _rows(_source(), Path(runs[0]))
    assert {row.score for row in unmasked} == {0.0}  # no mask: every block ties
    assert _verdicts(rows) == _verdicts(unmasked)


def test_another_build_is_warned_about_not_refused(runs, caplog):
    source = _source(scope={"arch": "x86_64", "exe_path": "/system/bin/other"})
    with caplog.at_level(logging.WARNING):
        rows = _rows(source, Path(runs[1]))
    assert _verdicts(rows)[real_key(1)] == "oracle:derived-state"
    assert "differs from the learned build in arch, exe_path" in caplog.text


def test_the_flat_self_test_scans_the_whole_buffer():
    """A raw buffer (no mappings) takes the whole-layer fallback and still finds blocks."""
    from memdiver.architect.vol3_recipe import self_test

    data = _heap_page(2) + _state_page(2)
    result = self_test(_source(), data, None)
    assert result.error is None, result.error
    assert (result.rows, result.proven) == (1, 1)  # unproven rows hidden once one is proven


def test_the_proof_reads_the_scudo_heap_before_file_memory(tmp_path, caplog):
    """Nothing learned, a cap of two pages: the apk pages come first in address order.

    The plugin reads the Scudo heap first, so the key is still proven, and the size cap
    is announced."""
    dump = write_large_app_run(tmp_path / "large_app.msl")
    source = _source(proof_mappings=())
    cap = "FIND_MAX_BYTES = 1 << 30"
    assert source.count(cap) == 1
    source = source.replace(cap, "FIND_MAX_BYTES = %d" % (2 * PAGE))
    with caplog.at_level(logging.WARNING):
        rows = _rows(source, dump)
    assert _verdicts(rows)[real_key(0)] == "oracle:derived-state"
    assert "size cap" in caplog.text
