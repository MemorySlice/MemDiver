"""Real-data gate of the propagated consensus + ``entropy_from="all"`` (R2 step 2).

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir
(unset -> skipped); capture v2b only. Ranking = the product's
``reduce_search_space`` with the non-invariant classes query
(structural, pointer, key_candidate), ``order="rank"``. A key kind's rank is
the best rank of a region covering any ground-truth occurrence of it, each
occurrence mapped into the slab with the member's own VA (``_walk_va_window``,
the ``class_window_va`` walk). Measured 2026-11-13 (``-s`` prints the table):

=========  ==========  ======================  ===========================
group      kind        propagate off, first    propagate on, entropy all
=========  ==========  ======================  ===========================
OpenSSH    enc_c2s     2  (1 reversed)         6  (any order)
OpenSSH    enc_s2c     5  (2)                  2
OpenSSH    mac_c2s     43 (42)                 8
OpenSSH    mac_s2c     15 (16)                 7
dropbear   mac_c2s     16 (14)                 12
dropbear   mac_s2c     6  (9)                  6
=========  ==========  ======================  ===========================

OpenSSH with ``heap:+off`` keys KEPT under propagation: enc_c2s 22, enc_s2c 4,
mac_c2s none, mac_s2c 27 (77 conflicts) -> ``DEFAULT_DROP_HEAP_KEYS = True``.
"""

from __future__ import annotations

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
from memdiver.engine.member_slab import member_slab_bytes

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
SECRET_LEN = 32
OPENSSH = [11794, 11892, 11848, 11948]
DROPBEAR = [11642, 11653, 11664, 11675]
GOCRYPTFS = [11970, 12011, 12056]
SSH_KINDS = ("enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c")
NON_INVARIANT = [ByteClass.STRUCTURAL, ByteClass.POINTER, ByteClass.KEY_CANDIDATE]
#: R0b baseline (propagate off, entropy from member 0, forward order).
OPENSSH_BASELINE = {"enc_c2s": 2, "enc_s2c": 5, "mac_c2s": 43, "mac_s2c": 15}
DROPBEAR_BASELINE = {"mac_c2s": 16, "mac_s2c": 6}

pytestmark = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")


@pytest.fixture(scope="module")
def truth():
    records = json.loads((CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r for r in records}


@pytest.fixture(scope="module")
def sources(tmp_path_factory):
    lime, isf = CAPTURE_DIR / f"{STEM}.lime", CAPTURE_DIR / f"{STEM}.isf.json"
    sha = file_sha256(lime)
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    out = tmp_path_factory.mktemp("views")
    opened = {}
    for pid in OPENSSH + DROPBEAR + GOCRYPTFS:
        desc = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=pid, profile=profile)
        opened[pid] = Vol3LayerSource(desc.write(out / f"{pid}.mdview"))
        opened[pid].open()
    yield opened
    for src in opened.values():
        src.close()


def _ranks(sources, truth, pids, regime, *, propagate, entropy_from="all",
           drop_heap_keys=None):
    """``({kind: best rank}, cm, seconds)`` of one build + ranking."""
    t0 = time.perf_counter()
    members = [sources[p] for p in pids]
    cm = ConsensusVector()
    cm.build_from_sources(members, alignment=regime, propagate=propagate,
                          drop_heap_keys=drop_heap_keys)
    data = member_slab_bytes(cm, members) if entropy_from == "all" else None
    res = reduce_search_space(cm.variance, cm.reference_bytes, cm.num_dumps,
                              classes=NON_INVARIANT, order="rank",
                              entropy_from=entropy_from, member_data=data,
                              object_rows=cm.object_rows)
    best = {}
    for i, pid in enumerate(pids):
        for frame in truth[pid]["frames"]:
            pos = {slab + k for _w, n, slab, _r in
                   cm._walk_va_window(i, int(frame["va"], 16), SECRET_LEN) for k in range(n)}
            rank = next((r.rank for r in res.regions
                         if any(r.offset <= p < r.offset + r.length for p in pos)), None)
            if rank is not None:
                best[frame["secret"]] = min(best.get(frame["secret"], rank), rank)
    return best, cm, time.perf_counter() - t0


def test_openssh_every_key_kind_ranks_top_10_in_any_member_order(sources, truth):
    orders = [OPENSSH, OPENSSH[::-1], OPENSSH[1:] + OPENSSH[:1]]
    results = [_ranks(sources, truth, o, "module_relative", propagate=True) for o in orders]
    for best, cm, secs in results:
        print(f"\nOpenSSH propagate+all: {best} ({secs:.2f}s) "
              f"propagation={cm.alignment_report.propagation}")
    first = results[0][0]
    assert set(first) == set(SSH_KINDS) and max(first.values()) <= 10
    assert all(best == first for best, _cm, _s in results)


def test_openssh_propagated_key_regions_name_their_path(sources, truth):
    _best, cm, _s = _ranks(sources, truth, OPENSSH, "module_relative", propagate=True)
    prop = cm.alignment_report.propagation
    assert prop["heap_keys_dropped"] is True and prop["max_depth"] == 5
    assert prop["rows"] > 0 and cm.object_rows[0].slab_offset == prop["slab_start"]


def test_openssh_keeping_heap_keys_ranks_worse(sources, truth):
    kept, _cm, _s = _ranks(sources, truth, OPENSSH, "module_relative",
                           propagate=True, drop_heap_keys=False)
    dropped, _cm, _s = _ranks(sources, truth, OPENSSH, "module_relative", propagate=True)
    print(f"\nOpenSSH heap keys kept: {kept}; dropped: {dropped}")
    assert len(kept) < len(SSH_KINDS) or max(kept.values()) > max(dropped.values())


def test_propagate_off_keeps_the_r0b_baseline(sources, truth):
    ssh, cm, _s = _ranks(sources, truth, OPENSSH, "module_relative",
                         propagate=False, entropy_from="first")
    assert ssh == OPENSSH_BASELINE
    assert cm.object_rows == [] and cm.alignment_report.propagation is None
    assert "propagation" not in cm.alignment_report.to_dict()
    db, _cm, _s = _ranks(sources, truth, DROPBEAR, "virtual_address",
                         propagate=False, entropy_from="first")
    assert db == DROPBEAR_BASELINE


def test_dropbear_is_no_worse_than_the_baseline_in_any_order(sources, truth):
    for order in (DROPBEAR, DROPBEAR[::-1]):
        best, cm, secs = _ranks(sources, truth, order, "virtual_address", propagate=True)
        print(f"\ndropbear propagate+all {order[0]}..: {best} ({secs:.2f}s) "
              f"rows={cm.alignment_report.propagation['rows']}")
        assert all(best[k] <= DROPBEAR_BASELINE[k] for k in DROPBEAR_BASELINE)


def test_gocryptfs_report_only(sources, truth):
    for regime in ("module_relative", "virtual_address"):
        best, cm, secs = _ranks(sources, truth, GOCRYPTFS, regime, propagate=True)
        prop = cm.alignment_report.propagation
        print(f"\ngocryptfs {regime}: {best or 'no key region'} ({secs:.2f}s) "
              f"pairs={prop['pairs']} stale={prop['stale_rows']} conflicts={prop['conflicts']}")
