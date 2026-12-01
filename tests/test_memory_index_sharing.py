"""The screen index of one reference buffer is shared inside a scope (engine.oracle_memory_screen).

An N-sweep binds a fresh memory-proof oracle per checkpoint and again for its
escalation, all over the same reference bytes. Before, every bind rebuilt the
index (``np.unique`` over every aligned word, ~12 s on a 220 MB dump). Inside
``shared_memory_index`` the tables are built once per buffer; verdicts and
per-checkpoint stats stay per oracle. Synthetic data only; no key bytes printed.
"""

from __future__ import annotations

import random

import numpy as np
import pytest

from memdiver.engine import oracle_memory_screen as oms
from memdiver.engine.memory_bound_oracle import MemoryBoundOracle
from memdiver.engine.oracle_memory_screen import SIGMA, MemoryIndex, shared_memory_index
from memdiver.engine.resources.format_oracle import FormatOracleAdapter

SIZE = 16 * 1024


def _buffer(seed: int = 3) -> bytes:
    data = bytearray(random.Random(seed).randbytes(SIZE))
    data[0x100:0x100 + len(SIGMA)] = SIGMA
    return bytes(data)


@pytest.fixture
def unique_calls(monkeypatch):
    """Count index builds (``np.unique`` calls made by the screen module)."""
    calls = []
    real = np.unique

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(oms.np, "unique", counting)
    return calls


def test_same_buffer_in_scope_builds_the_index_once(unique_calls):
    data = _buffer()
    with shared_memory_index():
        first, second = MemoryIndex(data), MemoryIndex(data)
        assert first.words is second.words
        assert first.sigma_keys is second.sigma_keys
    assert len(unique_calls) == 1


def test_without_scope_every_index_builds_its_own(unique_calls):
    data = _buffer()
    first, second = MemoryIndex(data), MemoryIndex(data)
    assert np.array_equal(first.words, second.words)
    assert first.words is not second.words
    assert len(unique_calls) == 2


def test_shared_tables_equal_fresh_tables():
    data = _buffer()
    fresh = MemoryIndex(data)
    with shared_memory_index():
        MemoryIndex(data).words  # noqa: B018 - warm the shared tables
        shared = MemoryIndex(data)
        assert np.array_equal(shared.words, fresh.words)
        assert shared.sigma_keys == fresh.sigma_keys


def test_equal_content_in_a_different_object_misses(unique_calls):
    data = _buffer()
    twin = bytes(bytearray(data))
    assert twin == data and twin is not data
    with shared_memory_index():
        assert MemoryIndex(data).words is not MemoryIndex(twin).words
    assert len(unique_calls) == 2


def test_different_content_and_length_miss():
    data = _buffer(3)
    other = _buffer(4)
    shorter = data[:SIZE - 8]
    with shared_memory_index():
        base = MemoryIndex(data).words
        assert not np.array_equal(MemoryIndex(other).words, base)
        assert len(MemoryIndex(shorter).words) <= len(base)
        assert MemoryIndex(shorter).words is not base


def test_mutable_buffer_is_never_shared_so_a_mutation_is_seen():
    data = bytearray(_buffer())
    with shared_memory_index():
        before = MemoryIndex(data).words
        data[0:8] = (0x1122334455667788).to_bytes(8, "little")
        after = MemoryIndex(data).words
        assert after is not before
        assert 0x1122334455667788 in after


def test_leaving_the_scope_invalidates_it(unique_calls):
    data = _buffer()
    with shared_memory_index():
        MemoryIndex(data).words  # noqa: B018
    with shared_memory_index():
        MemoryIndex(data).words  # noqa: B018
    MemoryIndex(data).words  # noqa: B018
    assert len(unique_calls) == 3
    assert oms._SCOPE.get() is None


def test_nested_scope_joins_the_outer_one(unique_calls):
    data = _buffer()
    with shared_memory_index():
        MemoryIndex(data).words  # noqa: B018
        with shared_memory_index():
            MemoryIndex(data).words  # noqa: B018
        MemoryIndex(data).words  # noqa: B018
    assert len(unique_calls) == 1


def test_scope_is_reset_after_an_exception():
    with pytest.raises(RuntimeError):
        with shared_memory_index():
            raise RuntimeError("boom")
    assert oms._SCOPE.get() is None


def test_bound_oracles_share_the_index_but_not_stats_or_verdicts(unique_calls):
    data = _buffer()
    adapter = FormatOracleAdapter("derived-state", {"chain": "aes"})
    probes = [data[i:i + 32] for i in range(0, 256, 8)]
    with shared_memory_index():
        first = MemoryBoundOracle(adapter, data)
        admitted = first.prescreen(probes)
        for probe, ok in zip(probes, admitted):
            if ok:
                first.verify_admitted(probe)
        second = MemoryBoundOracle(adapter, data)
        assert second.prescreen(probes) == admitted
    assert len(unique_calls) == 1
    fresh = second.stats()
    assert fresh["admitted"] == sum(admitted)
    assert fresh["verified"] == 0 and fresh["proven"] == 0
    assert not any(second.is_memoized(p) for p in probes)


def test_run_nsweep_opens_a_scope_for_its_checkpoints(monkeypatch):
    from memdiver.engine import nsweep

    seen = []
    real = oms._tables_for

    def spy(data):
        seen.append(oms._SCOPE.get() is not None)
        return real(data)

    monkeypatch.setattr(oms, "_tables_for", spy)

    class _Source:
        def __init__(self, data):
            self._data = data

        def read_all(self):
            return self._data

    sources = [_Source(_buffer(s)) for s in range(3)]
    nsweep.run_nsweep(
        sources, n_values=[2, 3], oracle=FormatOracleAdapter("derived-state", {"chain": "aes"}).verify,
        reduce_kwargs=dict(alignment=8, density_threshold=0.5, entropy_window=32,
                           entropy_threshold=4.0, min_variance=500.0, min_region=16),
        key_sizes=(32,), stride=8, escalate=True,
    )
    assert seen and all(seen)
    assert oms._SCOPE.get() is None
