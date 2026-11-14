"""``reduce_search_space(entropy_from=..., member_data=..., object_rows=...)`` (R2 step 2).

The default (``"first"``) is pinned byte-identical to a call without the new
arguments; ``"all"`` must make the ranking independent of member order and
must not lose a region whose high-entropy copy is absent from member 0.
"""

from __future__ import annotations

import itertools
import json

import numpy as np
import pytest

from memdiver.core.variance import ByteClass
from memdiver.engine.candidate_pipeline import reduce_search_space
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.consensus_propagation import PropagatedRow
from memdiver.engine.member_slab import member_slab_bytes, read_member_slab

SIZE = 4096
CLASSES = [ByteClass.STRUCTURAL, ByteClass.POINTER, ByteClass.KEY_CANDIDATE]


def _members(n=4, seed=7):
    """Members sharing zeros except random 32-48 B 'keys' at fixed offsets."""
    rng = np.random.default_rng(seed)
    data = np.zeros((n, SIZE), dtype=np.uint8)
    for off, length in ((256, 32), (1024, 48), (2048, 40), (3072, 32)):
        data[:, off:off + length] = rng.integers(0, 256, (n, length), dtype=np.uint8)
    data[0, 3072:3104] = 0  # member 0 holds no copy of the last key
    return [bytes(row) for row in data]


def _variance(members):
    mat = np.stack([np.frombuffer(m, dtype=np.uint8) for m in members]).astype(np.float32)
    return np.var(mat, axis=0)


def _reduce(members, **kw):
    return reduce_search_space(_variance(members), members[0], len(members),
                               classes=CLASSES, order="rank", **kw)


def _dump(result):
    return json.dumps(result.to_dict(), sort_keys=True)


def test_default_is_byte_identical_to_first_and_ignores_member_data():
    members = _members()
    plain = _dump(_reduce(members))
    assert _dump(_reduce(members, entropy_from="first")) == plain
    assert _dump(_reduce(members, entropy_from="first", member_data=members)) == plain
    assert "entropy_from" not in json.loads(plain)["thresholds"]
    assert all("propagation" not in r for r in json.loads(plain)["regions"])


def test_first_loses_the_key_member_0_lacks_and_all_keeps_it():
    members = _members()
    first = _reduce(members)
    every = _reduce(members, entropy_from="all", member_data=members)
    assert not any(r.offset <= 3072 < r.offset + r.length for r in first.regions)
    assert any(r.offset <= 3072 < r.offset + r.length for r in every.regions)
    assert every.thresholds["entropy_from"] == "all"


def test_all_ranks_do_not_depend_on_member_order():
    members = _members()
    seen = set()
    for perm in itertools.permutations(members):
        res = _reduce(list(perm), entropy_from="all", member_data=list(perm))
        seen.add(tuple((r.offset, r.length, r.rank, r.score) for r in res.regions))
    assert len(seen) == 1


def test_all_scores_the_mean_region_entropy():
    members = _members()
    res = _reduce(members, entropy_from="all", member_data=members)
    key = next(r for r in res.regions if r.offset <= 3072 < r.offset + r.length)
    first = _reduce(members[1:] + members[:1], entropy_from="first")
    other = next(r for r in first.regions if r.offset <= 3072 < r.offset + r.length)
    assert key.region_entropy < other.region_entropy  # member 0's zeros pull the mean


@pytest.mark.parametrize("kw, match", [
    ({"entropy_from": "max"}, "entropy_from"),
    ({"entropy_from": "all"}, "member_data"),
    ({"entropy_from": "all", "member_data": [b"\0" * 10]}, "shorter"),
])
def test_bad_entropy_arguments_raise(kw, match):
    with pytest.raises(ValueError, match=match):
        _reduce(_members(), **kw)


def test_regions_overlapping_object_rows_carry_their_path():
    members = _members()
    rows = [PropagatedRow(1000, 100, "mod:/bin/app:0x10 -> +0x8", 2, "free", "allocator")]
    res = _reduce(members, object_rows=rows)
    hit = next(r for r in res.regions if r.offset <= 1024 < r.offset + r.length)
    assert hit.propagation[0]["path"] == "mod:/bin/app:0x10 -> +0x8"
    assert (hit.propagation[0]["depth"], hit.propagation[0]["state"]) == (2, "free")
    assert hit.to_dict()["propagation"] == hit.propagation
    miss = next(r for r in res.regions if r.offset > 2000)
    assert miss.propagation is None and "propagation" not in miss.to_dict()


class _VaSource:
    """Flat-mapped fake source: one VA range at ``base``."""

    def __init__(self, base, data):
        self.base, self.data = base, data

    def read_range(self, offset, length, view="raw"):
        return self.data[offset:offset + length]


def test_member_slab_reads_each_member_at_its_own_layout_va(monkeypatch):
    import memdiver.heap.memory as heap_memory

    class _Mem:
        def __init__(self, source):
            self.source = source

        def read(self, va, n):
            off = va - self.source.base
            return self.source.data[off:off + n] if 0 <= off <= len(self.source.data) - n else None

    monkeypatch.setattr(heap_memory, "VaMemory", _Mem)
    a = _VaSource(0x1000, b"AAAAbbbb")
    b = _VaSource(0x5000, b"ccccBBBB")
    cm = ConsensusVector()
    cm.size, cm.reference_bytes = 8, b"AAAAbbbb"
    cm.msl_layout = [(0, 4, [0x1000, 0x5004]), (4, 4, [0x1004, 0x5000])]
    assert read_member_slab(cm, a, 0) == b"AAAAbbbb" == cm.reference_bytes
    assert member_slab_bytes(cm, [a, b]) == [b"AAAAbbbb", b"BBBBcccc"]


def test_member_slab_of_a_flat_build_is_the_flat_prefix():
    cm = ConsensusVector()
    cm.size, cm.reference_bytes = 3, b"xyz"
    assert read_member_slab(cm, b"abcdef", 1) == b"abc"
