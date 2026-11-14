"""Real-data gate of Go span pairing (R2 steps 3 + 4), captures v2b and v2c.

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir
(unset -> skipped). The three gocryptfs daemons of each stem are built with
``module_relative`` + ``propagate=True``, ranked with ``entropy_from="all"`` and
the non-invariant classes query (structural, pointer, key_candidate), in EVERY
member order. A ground-truth master-key occurrence is mapped into the slab with
the member's own VA (``_walk_va_window``). Measured 2026-11-13 (``-s`` prints it).

Step 4 (object precedence + shift pairing):

=====  =====  ===========================  ==============================  =====
stem   pid    occurrence (VA)              covering row (only)             rank
=====  =====  ===========================  ==============================  =====
v2b    11970  0xc000096220 / 0xc0000964a0  go_span free #4 / #9            5/6
v2b    12011  0xc0000ba220 / 0xc0000ba4a0  go_span free #4 / #9            5/6
v2b    12056  0xc0000ba220 / 0xc0000ba4a0  go_span free #4 / #9            5/6
v2c    11989  0xc00001a1a0 / 0xc00001a420  go_span free #3 / #8 @shift     11/12
v2c    12032  0xc00001a2a0 / 0xc00001a520  go_span free #3 / #8 @shift     11/12
v2c    12075  0xc00001a2a0 / 0xc00001a520  go_span free #3 / #8 @shift     11/12
=====  =====  ===========================  ==============================  =====

* v2b: the positional ``anon:va:`` rows of page 0xc0000ba000 no longer pair
  12011/12056's key with 11970's unrelated bytes -- every VA a span row covers
  in any member left the positional slab (object precedence).
* v2c: 11989's key span (1 live slot, key in slots 3/8) now pairs with the
  others' (3 live slots, key in 5/10) by similarity under a slot shift of +2
  (``#3@shift=0,2,2``). Ranks 1-10 are other freed slots of the same key spans
  (gocryptfs' derived-key residue) plus a span-13 residue, two positional rows
  -- the master key itself ranks 11/12, one place short of the top-10 target.

Step 3 (before) was: v2b 11/12, 4/9, 4/9; v2c 169/170, 14/19, 14/19, with:

* v2b: the key span (spanclass 21, live slots 0-1) pairs by signature in all
  three daemons and every key copy is covered by a ``span:21:..#4`` / ``#9``
  row; 11970's copies rank 11/12 because six positional ``anon:va:`` rows of
  page 0xc0000ba000 outrank them -- VA-identical keying pairs 12011/12056's
  key span with 11970's unrelated bytes at the same VA. Without the Go arena's
  ``anon:va:`` keys every copy ranks 5/6 in every order (scratch experiment):
  span pairing must supersede the positional rows of the spans it pairs.
* v2c: the key spans do not share a signature. 11989's span has 1 live slot,
  12032/12075's have 3 (its allocation history is two objects shorter: its
  keys sit in slots 3/8, theirs in 5/10), so exact signature pairing cannot
  pair them; a similarity match with a slot shift would be needed.
"""

from __future__ import annotations

import itertools
import json
import os
import time
from pathlib import Path

import pytest

from memdiver.core.image.context import file_sha256
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.variance import ByteClass
from memdiver.engine.candidate_pipeline import reduce_search_space
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.go_span_pairing import EXTENT_GO_SPAN
from memdiver.engine.member_slab import member_slab_bytes

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEMS = {
    "v2b": "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
    "v2c": "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic",
}
SECRET_LEN = 32
NON_INVARIANT = [ByteClass.STRUCTURAL, ByteClass.POINTER, ByteClass.KEY_CANDIDATE]
#: Measured ranks per daemon (both copies), identical in every member order.
MEASURED = {
    "v2b": {11970: [5, 6], 12011: [5, 6], 12056: [5, 6]},
    "v2c": {11989: [11, 12], 12032: [11, 12], 12075: [11, 12]},
}

pytestmark = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{stem}{ext}").is_file() for stem in STEMS.values()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture dir holding v2b and v2c")


def _daemons(stem):
    records = json.loads((CAPTURE_DIR / f"{stem}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r for r in records if r["group"] == "gocryptfs" and r["role"] == "daemon"}


@pytest.fixture(scope="module")
def opened(tmp_path_factory):
    """``image -> (truth, {pid: open source})`` for both stems."""
    out, result, sources = tmp_path_factory.mktemp("go_span_views"), {}, []
    for image, stem in STEMS.items():
        lime, isf = CAPTURE_DIR / f"{stem}.lime", CAPTURE_DIR / f"{stem}.isf.json"
        sha = file_sha256(lime)
        profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
        truth, srcs = _daemons(stem), {}
        for pid in truth:
            desc = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=pid, profile=profile)
            srcs[pid] = Vol3LayerSource(desc.write(out / f"{image}_{pid}.mdview"))
            srcs[pid].open()
            sources.append(srcs[pid])
        result[image] = (truth, srcs)
    yield result
    for src in sources:
        src.close()


def _occurrences(cm, order, truth):
    """``(pid, va, slab positions, covering row sources)`` per GT occurrence."""
    n_base = len(cm.msl_layout) - len(cm.object_rows)
    for i, pid in enumerate(order):
        for frame in truth[pid]["frames"]:
            va, pos, rows = int(frame["va"], 16), set(), []
            for _w, n, slab, row in cm._walk_va_window(i, va, SECRET_LEN):
                pos.update(range(slab, slab + n))
                rows.append(cm.object_rows[row - n_base] if row >= n_base else None)
            yield pid, va, pos, rows


def _row_kind(row):
    """``(extent source, state, slot, shifted?)`` -- member-order independent
    (a shift path lists its offsets in member order)."""
    slot, _sep, shift = row.path.rsplit("#", 1)[1].partition("@shift=")
    return row.extent_source, row.state, slot, bool(shift)


def _gate(truth, srcs, order):
    t0 = time.perf_counter()
    members = [srcs[p] for p in order]
    cm = ConsensusVector()
    cm.build_from_sources(members, alignment="module_relative", propagate=True)
    res = reduce_search_space(cm.variance, cm.reference_bytes, cm.num_dumps,
                              classes=NON_INVARIANT, order="rank", entropy_from="all",
                              member_data=member_slab_bytes(cm, members),
                              object_rows=cm.object_rows)
    ranks, rows = {}, {}
    for pid, va, pos, covering in _occurrences(cm, order, truth):
        ranks.setdefault(pid, []).append(next(
            (r.rank for r in res.regions if any(r.offset <= p < r.offset + r.length
                                                for p in pos)), None))
        rows[(pid, va)] = [_row_kind(r) if r else "positional" for r in covering]
    return {p: sorted(v) for p, v in ranks.items()}, rows, cm, time.perf_counter() - t0


@pytest.mark.parametrize("image", sorted(STEMS))
def test_gocryptfs_key_ranks_are_member_order_independent(opened, image):
    truth, srcs = opened[image]
    seen = []
    for order in itertools.permutations(sorted(truth)):
        ranks, rows, cm, secs = _gate(truth, srcs, list(order))
        prop = cm.alignment_report.propagation
        print(f"\n{image} {list(order)}: {ranks} ({secs:.2f}s) pairs={prop['pairs']} "
              f"conflicts={prop['conflicts']} go_spans={prop.get('go_spans')}")
        seen.append((ranks, rows, prop["pairs"], prop["conflicts"]))
    assert all(s == seen[0] for s in seen)
    assert seen[0][0] == MEASURED[image]


def test_v2b_every_key_copy_is_covered_by_its_freed_span_slot_only(opened):
    truth, srcs = opened["v2b"]
    _ranks, rows, cm, _s = _gate(truth, srcs, sorted(truth))
    for (_pid, va), covering in rows.items():
        slot = "4" if va & 0xFFF == 0x220 else "9"
        assert covering == [(EXTENT_GO_SPAN, "free", slot, False)]  # no positional row
    prop = cm.alignment_report.propagation
    assert prop["go_spans"]["enabled"] and prop["go_spans"]["signature_pairs"] > 0
    assert prop["precedence"]["rebuilt"]


def test_v2c_key_spans_pair_only_under_a_slot_shift(opened):
    truth, srcs = opened["v2c"]
    _ranks, rows, cm, _s = _gate(truth, srcs, sorted(truth))
    for (pid, va), covering in rows.items():
        slot = str(((va & 0xFFF) - 0x20) // 0x80 - (0 if pid == 11989 else 2))
        assert covering == [(EXTENT_GO_SPAN, "free", slot, True)]
    spans = cm.alignment_report.propagation["go_spans"]
    assert spans["shift_pairs"] > 0
