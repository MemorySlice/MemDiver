"""Check pipeline errors for locked and empty decrypted captures.

Consensus, pattern export, N-sweep, and automatic floor selection
must report a locked encrypted MSL as ``encrypted_dump_locked``.
They can distinguish that state from an empty view after successful
decryption. The fixture needs the AES-256-GCM backend.
"""

from __future__ import annotations

import os
from pathlib import Path

import numpy as np
import pytest

from memdiver.app import tools_pipeline
from memdiver.core.service_errors import CapabilityError, EncryptedDumpLockedError


def _write_encrypted_msl(path: Path, key: bytes, *, data=b"\xCD" * 4096) -> None:
    from memdiver.msl.writer import MslEncryptionConfig, MslWriter

    cfg = MslEncryptionConfig(raw_key=key)
    w = MslWriter(str(path), pid=7, encryption=cfg)
    w.add_memory_region(0x1000, data)
    w.add_end_of_capture()
    w.write()


@pytest.fixture
def locked_msl(tmp_path):
    """Create two encrypted captures that the producers open without a key."""
    from memdiver.msl import crypto
    from memdiver.msl.enums import EncAlgo

    if not crypto.cipher_is_available(EncAlgo.AES_256_GCM):
        pytest.skip("AES-256-GCM backend not installed")
    key = os.urandom(32)
    a = tmp_path / "a.msl"
    b = tmp_path / "b.msl"
    _write_encrypted_msl(a, key)
    _write_encrypted_msl(b, key)
    return str(a), str(b)


def test_consensus_locked_raises_encrypted_dump_locked(tmp_path, locked_msl):
    a, b = locked_msl
    with pytest.raises(EncryptedDumpLockedError) as excinfo:
        tools_pipeline.consensus(dump_paths=[a, b], output_dir=str(tmp_path / "out"))
    assert excinfo.value.code == "encrypted_dump_locked"
    # NOT the old misattributed empty-variance message.
    assert "empty or mismatched" not in str(excinfo.value)


def test_export_pattern_locked_raises_encrypted_dump_locked(tmp_path, locked_msl):
    a, b = locked_msl
    with pytest.raises(EncryptedDumpLockedError) as excinfo:
        tools_pipeline.export_pattern(dump_paths=[a, b], output_dir=str(tmp_path / "out"))
    assert excinfo.value.code == "encrypted_dump_locked"
    # NOT the old misattributed no-regions message.
    assert "No KEY_CANDIDATE" not in str(excinfo.value)


def test_n_sweep_locked_raises_encrypted_dump_locked(tmp_path, locked_msl):
    a, b = locked_msl
    # The lock is detected while opening sources, before the oracle is loaded,
    # so no valid oracle is required to prove the fix (old behaviour was a
    # silent first_hit_n=None negative).
    with pytest.raises(EncryptedDumpLockedError) as excinfo:
        tools_pipeline.n_sweep(
            source_paths=[a, b],
            oracle_path=str(tmp_path / "unused_oracle.py"),
            output_dir=str(tmp_path / "out"),
            n_values=[2],
        )
    assert excinfo.value.code == "encrypted_dump_locked"


def test_auto_floor_locked_raises_encrypted_dump_locked(tmp_path, locked_msl):
    a, _b = locked_msl
    variance_path = tmp_path / "variance.npy"
    np.save(variance_path, np.zeros(64, dtype=np.float32))
    # The reference dump is locked; the lock is detected right after loading the
    # variance and before the oracle is loaded, so no valid oracle is required.
    with pytest.raises(EncryptedDumpLockedError) as excinfo:
        tools_pipeline.auto_floor(
            variance_path=str(variance_path),
            reference_path=a,
            oracle_path=str(tmp_path / "unused_oracle.py"),
            output_dir=str(tmp_path / "out"),
            num_dumps=2,
        )
    assert excinfo.value.code == "encrypted_dump_locked"


def test_consensus_empty_decrypted_keeps_existing_error(tmp_path):
    """Guard against over-triggering: a genuinely empty-but-DECRYPTED input
    must still raise the existing empty-result CapabilityError, NOT the new
    EncryptedDumpLockedError. Two empty plaintext dumps have no key state
    (decrypted=True) yet produce a size-0 consensus."""
    a = tmp_path / "a.dump"
    b = tmp_path / "b.dump"
    a.write_bytes(b"")
    b.write_bytes(b"")
    with pytest.raises(CapabilityError) as excinfo:
        tools_pipeline.consensus(dump_paths=[str(a), str(b)], output_dir=str(tmp_path / "out"))
    assert not isinstance(excinfo.value, EncryptedDumpLockedError)
    assert "empty or mismatched" in str(excinfo.value)
