"""open_dump refuses a gzip-compressed MSL capture loudly (dump.compressed_capture).

Before the fix a ``.msl.gz`` fell through to the opaque raw source, so a byte
search or hex view silently answered about the gzip stream instead of the
capture. A gzip that does not wrap an MSL keeps the raw behaviour.
"""

import gzip
from pathlib import Path

import pytest

from memdiver.core.dump_source import (
    MslDumpSource,
    RawDumpSource,
    _is_gzipped_msl,
    _refuse_compressed_msl,
    open_dump,
)
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.msl.enums import FILE_MAGIC

REPO_SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "wireguard_go_psk.msl.gz"


def _gzip_bytes(path: Path, payload: bytes) -> Path:
    with gzip.open(path, "wb") as handle:
        handle.write(payload)
    return path


@pytest.fixture()
def plain_msl(tmp_path: Path) -> Path:
    from tests.fixtures.generate_msl_fixtures import write_msl_fixture

    return write_msl_fixture(tmp_path / "plain.msl")


def test_gzipped_msl_is_refused_with_code(tmp_path, plain_msl):
    gz = _gzip_bytes(tmp_path / "cap.msl.gz", plain_msl.read_bytes())
    with pytest.raises(CapabilityError) as info:
        open_dump(gz)
    err = info.value
    assert err.code == "dump.compressed_capture"
    assert err.category == ErrorCategory.INVALID_INPUT
    assert "compressed MSL capture" in str(err)
    assert f"gunzip -k {gz}" in str(err)


def test_tiny_gzipped_magic_only_is_refused(tmp_path):
    gz = _gzip_bytes(tmp_path / "tiny.bin", FILE_MAGIC)
    with pytest.raises(CapabilityError) as info:
        open_dump(gz)
    assert info.value.code == "dump.compressed_capture"


def test_gzipped_non_msl_keeps_raw_behaviour(tmp_path):
    gz = _gzip_bytes(tmp_path / "notes.txt.gz", b"just some text, not a capture")
    with open_dump(gz) as src:
        assert isinstance(src, RawDumpSource)
        assert src.read_range(0, 2) == b"\x1f\x8b"


def test_truncated_gzip_keeps_raw_behaviour(tmp_path):
    bad = tmp_path / "trunc.gz"
    bad.write_bytes(b"\x1f\x8b\x08\x00garbage")
    with open_dump(bad) as src:
        assert isinstance(src, RawDumpSource)


def test_plain_msl_still_opens(plain_msl):
    with open_dump(plain_msl) as src:
        assert isinstance(src, MslDumpSource)


def test_is_gzipped_msl_ignores_non_gzip_header(tmp_path, plain_msl):
    assert _is_gzipped_msl(plain_msl, plain_msl.read_bytes()[:18]) is False
    _refuse_compressed_msl(plain_msl, plain_msl.read_bytes()[:18])  # no raise


@pytest.mark.skipif(not REPO_SAMPLE.is_file(), reason="in-repo sample missing")
def test_shipped_sample_is_refused():
    with pytest.raises(CapabilityError) as info:
        open_dump(REPO_SAMPLE)
    assert info.value.code == "dump.compressed_capture"
