"""Materialize keeps the source ``.msl``'s integrity HashAlgo (spec Table 12).

Before, the copy was written with the writer default (BLAKE3 when the
``blake3`` package is importable), so a SHA-256-chained source came out
BLAKE3-chained. A caller-pinned ``default_hash_algo()`` block still wins (the
sample builders pin SHA-256), and an algorithm not computable here falls back
to the writer default.
"""

from __future__ import annotations

import gzip
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.msl import hashing
from memdiver.msl.enums import HashAlgo
from memdiver.msl.integrity import verify_chain
from memdiver.msl.materialize import (inherited_hash_algo, materialize_msl,
                                      stored_regions)
from memdiver.msl.reader import MslReader
from memdiver.msl.writer import default_hash_algo, pinned_default_hash_algo
from tests.fixtures import generate_msl_fixtures as gen

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "gocryptfs_aes.msl.gz"


@pytest.fixture
def sha256_sample(tmp_path: Path) -> Path:
    out = tmp_path / "gocryptfs_aes.msl"
    with gzip.open(SAMPLE, "rb") as src, out.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    return out


def _materialize_all(src: Path, out: Path) -> None:
    with MslReader(src) as reader:
        regions = stored_regions(reader, None)
        materialize_msl(reader, src, out, regions, [True] * len(regions), "all")


def _algo_and_chain(path: Path):
    with MslReader(path) as reader:
        return HashAlgo(reader.file_header.hash_algo), verify_chain(reader)


def test_sha256_source_materializes_sha256_and_verifies(sha256_sample, tmp_path):
    assert _algo_and_chain(sha256_sample)[0] == HashAlgo.SHA256
    out = tmp_path / "copy.msl"
    _materialize_all(sha256_sample, out)
    algo, report = _algo_and_chain(out)
    assert algo == HashAlgo.SHA256
    assert report.valid, report.errors
    assert report.file_hash_ok is not False


def test_blake3_source_materializes_blake3_and_verifies(tmp_path):
    pytest.importorskip("blake3")
    src = tmp_path / "b3.msl"
    with default_hash_algo(HashAlgo.BLAKE3):
        gen.write_msl_fixture(src)
    assert _algo_and_chain(src)[0] == HashAlgo.BLAKE3
    out = tmp_path / "copy.msl"
    with default_hash_algo(HashAlgo.SHA256):  # pin wins over the source ...
        _materialize_all(src, tmp_path / "pinned.msl")
    _materialize_all(src, out)                 # ... and without a pin it is kept
    assert _algo_and_chain(tmp_path / "pinned.msl")[0] == HashAlgo.SHA256
    algo, report = _algo_and_chain(out)
    assert algo == HashAlgo.BLAKE3
    assert report.valid, report.errors


def test_caller_pin_wins_over_source_algo(sha256_sample, tmp_path):
    pytest.importorskip("blake3")
    out = tmp_path / "pinned.msl"
    with default_hash_algo(HashAlgo.BLAKE3):
        _materialize_all(sha256_sample, out)
    algo, report = _algo_and_chain(out)
    assert algo == HashAlgo.BLAKE3
    assert report.valid, report.errors


def test_inherited_hash_algo_returns_source_algo():
    assert inherited_hash_algo(SimpleNamespace(hash_algo=HashAlgo.SHA256)) == HashAlgo.SHA256


def test_inherited_hash_algo_unknown_code_falls_back():
    assert inherited_hash_algo(SimpleNamespace(hash_algo=0xFE)) is None


def test_inherited_hash_algo_blake3_unavailable_falls_back(monkeypatch):
    def _unavailable():
        raise hashing.HashAlgoUnavailable("no blake3")
    monkeypatch.setattr(hashing, "_blake3_hasher", _unavailable)
    assert inherited_hash_algo(SimpleNamespace(hash_algo=HashAlgo.BLAKE3)) is None


def test_inherited_hash_algo_defers_to_a_pin():
    with default_hash_algo(HashAlgo.SHA256):
        assert inherited_hash_algo(SimpleNamespace(hash_algo=HashAlgo.SHA256)) is None


def test_pinned_default_hash_algo():
    assert pinned_default_hash_algo() is None
    with default_hash_algo(HashAlgo.SHA256):
        assert pinned_default_hash_algo() == HashAlgo.SHA256
    assert pinned_default_hash_algo() is None
