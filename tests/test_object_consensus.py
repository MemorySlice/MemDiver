"""``engine.object_consensus``: the slab helper shared by Scudo and pointer alignment.

The Scudo pin rebuilds every Scudo fixture's vector through the helper from the
build's own rows + chunk bytes and requires it to match byte for byte.
"""

from __future__ import annotations

import numpy as np
import pytest

from memdiver.core.region_align import AlignedSlice
from memdiver.engine.consensus import AlignmentReport
from memdiver.engine.object_consensus import build_object_vector, slab_length
from memdiver.engine.scudo_chunk_consensus import build_chunk_consensus
from tests.fixtures.generate_scudo_msl_fixtures import (
    write_content_runs, write_neighbour_runs, write_scudo_msl_fixtures)


def _slice(key, vas, *datas):
    return AlignedSlice(key=key, page_offset=0, page_size=len(datas[0]),
                        source_vaddrs=list(vas), data=list(datas))


def test_objects_are_laid_end_to_end_with_per_byte_variance():
    slices = [_slice("a", (0x10, 0x20), b"\x00\x01", b"\x00\x03"),
              _slice("b", (0x30, 0x90), b"xyz", b"xyz")]
    report = AlignmentReport()
    cm, segments = build_object_vector(slices, ["d0", "d1"], None, report)
    assert slab_length(slices) == cm.size == 5
    assert cm.msl_layout == [(0, 2, [0x10, 0x20]), (2, 3, [0x30, 0x90])]
    assert cm.reference_bytes == b"\x00\x01xyz"
    assert cm.variance.tolist() == [0.0, 1.0, 0.0, 0.0, 0.0]
    assert cm.num_dumps == 2 and cm.dump_paths == ["d0", "d1"]
    assert cm.alignment_report is report
    assert [(s.key, s.slab_offset, s.length) for s in segments] == [("a", 0, 2), ("b", 2, 3)]
    assert segments[0].mean_variance == pytest.approx(0.5)
    assert segments[1].member_vas == (0x30, 0x90)


def test_no_slices_give_an_empty_vector():
    cm, segments = build_object_vector([], ["d0", "d1"], None)
    assert cm.size == 0 and cm.msl_layout == [] and segments == []


@pytest.mark.parametrize("writer, content", [
    (lambda root: write_scudo_msl_fixtures(root, 3), True),
    (lambda root: write_neighbour_runs(root, 3), True),
    (lambda root: write_content_runs(root, 3, statics=2, dynamics=1), True),
    (lambda root: write_content_runs(root, 3, statics=2, dynamics=1), False),
], ids=["fixtures", "neighbours", "content", "content-off"])
def test_scudo_vector_is_exactly_the_helpers_vector(tmp_path, writer, content):
    res = build_chunk_consensus(writer(tmp_path), content_alignment=content)
    slices = [_slice(row.sig, row.user_vas,
                     *(res.chunk_at_va(i, va).data for i, va in enumerate(row.user_vas)))
              for row in res.signatures]
    cm, segments = build_object_vector(slices, res.vector.dump_paths, None,
                                       res.vector.alignment_report)
    ref = res.vector
    assert cm.msl_layout == ref.msl_layout
    assert cm.reference_bytes == ref.reference_bytes
    assert cm.variance.tobytes() == ref.variance.tobytes()
    assert np.asarray(cm.classifications).tobytes() == np.asarray(ref.classifications).tobytes()
    assert (cm.size, cm.num_dumps, cm.dump_paths) == (ref.size, ref.num_dumps, ref.dump_paths)
    assert [s.mean_variance for s in segments] == [r.mean_variance for r in res.signatures]
