"""E3 cleanup: gzip capture refusal (I2), entropy per key length (E1), sibling default (S6)."""
from __future__ import annotations

import gzip
import inspect
from pathlib import Path

import pytest

from memdiver.app.tools_vol3_dev import vol3_exec_result
from memdiver.app.vol3_synth import _synth_guard_dumps
from memdiver.core.service_errors import CapabilityError, ErrorCategory

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "gocryptfs_aes.msl.gz"


@pytest.fixture
def gz_capture(tmp_path):
    if SAMPLE.is_file():
        return SAMPLE
    path = tmp_path / "x.msl.gz"
    path.write_bytes(gzip.compress(b"MEMSLICE" * 8))
    return path


def test_exec_refuses_gzip_capture(gz_capture):
    with pytest.raises(CapabilityError) as info:
        vol3_exec_result("msl.info", str(gz_capture))
    assert info.value.category is ErrorCategory.INVALID_INPUT
    assert info.value.code == "vol3.exec.compressed_capture"
    assert "gunzip -k" in str(info.value)


@pytest.mark.parametrize("probe", [False, True])
def test_synth_guard_refuses_gzip_capture(gz_capture, probe):
    with pytest.raises(CapabilityError) as info:
        _synth_guard_dumps([gz_capture], {}, None, probe=probe)
    assert info.value.code == "synth.vol3_plugin.compressed_capture"


def test_refuse_compressed_capture_raises_with_the_callers_code(gz_capture):
    from memdiver.app.composition import refuse_compressed_capture
    with pytest.raises(CapabilityError) as info:
        refuse_compressed_capture(gz_capture, "some.caller.code")
    assert info.value.category is ErrorCategory.INVALID_INPUT
    assert info.value.code == "some.caller.code"
    assert f"gunzip -k {gz_capture}" in str(info.value)


def test_refuse_compressed_capture_passes_plain_and_unreadable_files(tmp_path):
    from memdiver.app.composition import refuse_compressed_capture
    plain = tmp_path / "plain.msl"
    plain.write_bytes(b"MEMSLICE" * 8)
    refuse_compressed_capture(plain, "x")
    refuse_compressed_capture(tmp_path / "missing.msl", "x")  # left to the caller


def test_emit_entropy_threshold_follows_key_length():
    from memdiver.architect.vol3_recipe import entropy_threshold_for
    from memdiver.architect import vol3_recipe
    # H13: vol3_emit builds its recipe through the shared recipe_from_pattern.
    assert "entropy_threshold_for(key_length)" in inspect.getsource(
        vol3_recipe.recipe_from_pattern)
    assert entropy_threshold_for(16) < entropy_threshold_for(32)


def test_siblings_surfaces_default_to_one_member():
    import argparse

    from memdiver.api.routers import image as router
    from memdiver.cli.image import _add_siblings_parser
    from memdiver.mcp_server.tool_families import image as server  # H12: tools moved here

    assert router.SiblingsRequest.model_fields["min_members"].default == 1
    assert inspect.signature(router.image_siblings_get).parameters["min_members"].default == 1 \
        if hasattr(router, "image_siblings_get") else True
    parser = argparse.ArgumentParser()
    _add_siblings_parser(parser.add_subparsers())
    assert parser.parse_args(["siblings", "img"]).min_members == 1
    assert "min_members: int = 1, include_parent" in inspect.getsource(server)
