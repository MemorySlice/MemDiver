"""``module_relative`` keys an anonymous VMA whose start VA is identical in EVERY member.

Go programs (gocryptfs) keep their heap in an anonymous arena at the fixed hint
``0xc000000000``: ASLR moves the modules and ``[heap]`` but not the arena, so the
start VA is an ASLR-invariant key (``anon:va:{start:#x}:+offset``). Covers

* the keyer (what qualifies, what never does, precedence over heap/.bss),
* the cross-member set (``va_identical_anon_starts``),
* end-to-end consensus on fake processes, incl. the ``anon_va_keyed_bytes``
  diagnostic count,
* the default-unchanged pin: inputs with no VA-identical anonymous VMA keep the
  exact pre-existing keys, consensus and diagnostic,
* a real-data check on capture v2b (skips without ``MEMDIVER_SECRETS_CORPUS``).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np
import pytest

from memdiver.core.image.adapters import VM_SHARED, Vma
from memdiver.core.image.run_index import LayerRun, RunState
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.module_relative import (
    ANON_VA_PREFIX,
    MODULE_RELATIVE_UNKEYED,
    AlignmentVma,
    ModuleRelativeKeyer,
    alignment_vmas,
    va_identical_anon_starts,
    va_identical_anon_starts_of,
)
from memdiver.core.region_align import ALIGNMENT_MODULE_RELATIVE
from memdiver.core.variance import ByteClass
from memdiver.engine.consensus import ConsensusVector

P = 0x1000
EXE = "/usr/bin/app"
ARENA = 0xC000000000          # Go's fixed heap-arena hint
BASE_A, BASE_B, BASE_C = 0x555500000000, 0x561234560000, 0x7A0000000000
ARENA_PAGES = 4

#: (name, logical id, pages, file_backed, is_heap, offset from the ASLR base)
_BASE_PLAN = [
    (EXE, "exe0", 2, True, False, 0x0),
    (EXE, "exe1", 1, True, False, 2 * P),
    ("", "bss", 1, False, False, 3 * P),            # .bss: adjacent to the exe's last VMA
    ("[heap]", "heap", 2, False, True, 0x100000),
]
#: Keyed with no arena rule: exe 3 + bss 1 + heap 2 pages.
BASE_KEYED_BYTES = 6 * P


def _avma(start, pages, name, fb, heap, prot="rw-", flags=0) -> AlignmentVma:
    return AlignmentVma(start, start + pages * P, name, fb, heap, prot, flags)


def _anon(start, pages=ARENA_PAGES, name="Anonymous Mapping", prot="rw-", flags=0):
    return _avma(start, pages, name, False, False, prot, flags)


# ---------------------------------------------------------------------------
# Keyer
# ---------------------------------------------------------------------------

def test_a_va_identical_anon_vma_is_keyed_by_its_start_va():
    key = ModuleRelativeKeyer([_anon(ARENA)], {ARENA})
    assert key(ARENA) == f"{ANON_VA_PREFIX}0xc000000000:+0x000000000000"
    assert key(ARENA + P + 8) == "anon:va:0xc000000000:+0x000000001008"
    assert key(ARENA + ARENA_PAGES * P) is None          # past the VMA
    assert key(ARENA - 1) is None


def test_the_single_member_constructor_keeps_the_old_behaviour():
    assert ModuleRelativeKeyer([_anon(ARENA)])(ARENA) is None
    assert ModuleRelativeKeyer([_anon(ARENA)], frozenset())(ARENA) is None


def test_only_a_listed_start_is_keyed():
    key = ModuleRelativeKeyer([_anon(ARENA), _anon(0xD000000000)], {ARENA})
    assert key(ARENA) is not None
    assert key(0xD000000000) is None


@pytest.mark.parametrize("vma", [
    _anon(ARENA, name="[stack]"),
    _anon(ARENA, name="[vdso]"),
    _anon(ARENA, name="[vvar]"),
    _anon(ARENA, prot="---"),                    # guard region
    _anon(ARENA, prot="r--"),                    # read-only
    _anon(ARENA, prot=""),                       # protection unknown
    _anon(ARENA, flags=VM_SHARED),               # MAP_SHARED
])
def test_anonymous_memory_that_must_never_be_keyed_by_va(vma):
    assert not vma.is_va_keyable_anon
    assert ModuleRelativeKeyer([vma], {ARENA})(ARENA) is None


@pytest.mark.parametrize("name", ["<unresolved>", ""])
def test_file_backed_memory_is_never_keyed_by_va(name):
    vma = _avma(ARENA, ARENA_PAGES, name, True, False)
    assert not vma.is_va_keyable_anon
    assert ModuleRelativeKeyer([vma], {ARENA})(ARENA) is None


def test_a_module_keeps_its_module_key_even_when_its_start_is_listed():
    key = ModuleRelativeKeyer([_avma(ARENA, ARENA_PAGES, EXE, True, False)], {ARENA})
    assert key(ARENA + P) == f"mod:{EXE}:0x000000001000"


def test_heap_and_bss_keep_their_own_keys_even_when_listed():
    heap_at = 0x5000000
    vmas = [_avma(0x1000, 2, EXE, True, False),
            _anon(0x3000, pages=1),                        # .bss of EXE
            _avma(heap_at, 2, "[heap]", False, True)]
    key = ModuleRelativeKeyer(vmas, {0x3000, heap_at})
    assert key(0x3000) == f"mod:{EXE}:bss:+0x000000000000"
    assert key(heap_at + P) == "heap:+0x000000001000"


# ---------------------------------------------------------------------------
# The cross-member set
# ---------------------------------------------------------------------------

def test_the_set_is_the_starts_every_member_has():
    a = [_anon(ARENA), _anon(0xD000000000), _anon(0xE000000000)]
    b = [_anon(ARENA), _anon(0xD000000000)]
    c = [_anon(ARENA), _anon(0xF000000000)]
    assert va_identical_anon_starts([a, b, c]) == {ARENA}
    assert va_identical_anon_starts([a, b]) == {ARENA, 0xD000000000}


def test_a_member_whose_vma_does_not_qualify_removes_the_start():
    a, guard = [_anon(ARENA)], [_anon(ARENA, prot="---")]
    assert va_identical_anon_starts([a, guard]) == frozenset()
    assert va_identical_anon_starts([a, [_anon(ARENA, flags=VM_SHARED)]]) == frozenset()


@pytest.mark.parametrize("listings", [[], [None], [[_anon(ARENA)], None], [[_anon(ARENA)], []]])
def test_the_set_is_empty_without_a_listing_for_every_member(listings):
    assert va_identical_anon_starts(listings) == frozenset()


def test_the_set_of_sources_without_vmas_is_empty():
    class _NoVmas:
        pass
    assert va_identical_anon_starts_of([_NoVmas(), _NoVmas()]) == frozenset()


# ---------------------------------------------------------------------------
# Default-unchanged pin
# ---------------------------------------------------------------------------

def _base_listing(base: int, *, mmap_offset: int = 0x20000000) -> List[AlignmentVma]:
    out = [_avma(base + off, n, name, fb, heap)
           for name, _logical, n, fb, heap, off in _BASE_PLAN]
    out.append(_avma(base + mmap_offset, 1, "", False, False))   # plain mmap, base-relative
    return sorted(out, key=lambda v: v.start)


def _every_page_key(vmas: List[AlignmentVma], keyer) -> List[Optional[str]]:
    return [keyer(page) for v in vmas for page in range(v.start, v.end, P)]


def test_inputs_without_a_va_identical_anon_vma_keep_their_exact_keys():
    a, b = _base_listing(BASE_A), _base_listing(BASE_B)
    common = va_identical_anon_starts([a, b])
    assert common == frozenset()
    for vmas in (a, b):
        assert _every_page_key(vmas, ModuleRelativeKeyer(vmas, common)) \
            == _every_page_key(vmas, ModuleRelativeKeyer(vmas))
    # the pre-existing key scheme, spelled out
    keys = _every_page_key(a, ModuleRelativeKeyer(a))
    assert keys == [
        f"mod:{EXE}:0x000000000000", f"mod:{EXE}:0x000000001000",
        f"mod:{EXE}:0x000000002000", f"mod:{EXE}:bss:+0x000000000000",
        "heap:+0x000000000000", "heap:+0x000000001000", None]


# ---------------------------------------------------------------------------
# End-to-end consensus on fake processes
# ---------------------------------------------------------------------------

class _Process:
    """A process adapter: base-relative modules/heap + an optional fixed-VA arena."""

    def __init__(self, base: int, process: int, *, arena: Optional[int],
                 prot: str = "rw-", flags: int = 0, mmap_offset: Optional[int] = None):
        self._process = process
        self._vmas: List[Tuple[Vma, str]] = [
            (Vma(base + off, base + off + n * P, name, "rw-", heap, fb), logical)
            for name, logical, n, fb, heap, off in _BASE_PLAN]
        if arena is not None:
            self._vmas.append((Vma(arena, arena + ARENA_PAGES * P, "", prot, False,
                                   False, flags), "arena"))
        if mmap_offset is not None:
            self._vmas.append((Vma(base + mmap_offset, base + mmap_offset + P, "",
                                   "rw-", False, False), "mmap"))

    def vmas(self):
        return [v for v, _ in self._vmas]

    def runs(self):
        return [LayerRun(v.start, v.end - v.start, RunState.CAPTURED)
                for v, _ in self._vmas]

    def read(self, address, length):
        return bytes(self._byte(a) for a in range(address, address + length))

    def _byte(self, va):
        for vma, logical in self._vmas:
            if vma.start <= va < vma.end:
                off = va - vma.start
                if logical == "arena" and off < 32:     # the per-process "key"
                    return (self._process * 97 + off * 13 + 5) % 256
                return (sum(map(ord, logical)) * 7 + off * 3) % 251
        raise AssertionError(f"read outside every VMA: {va:#x}")

    def describe(self):
        return {"view": "process", "pid": 100 + self._process, "comm": "app"}

    def close(self):
        pass


def _view(tmp_path, name, process, **kw) -> Vol3LayerSource:
    base = kw.pop("base")
    (tmp_path / "img.lime").write_bytes(b"\x00" * 64)
    desc = ViewDescriptor("img.lime", "ab" * 32, ViewKind.PROCESS,
                          pid=100 + process, profile=ProfileRef("p.json"))
    path = desc.write(tmp_path / f"{name}.mdview")
    adapter = _Process(base, process, **kw)
    src = Vol3LayerSource(path, adapter_factory=lambda d, p: adapter)
    src.open()
    return src


def _build(sources) -> ConsensusVector:
    cm = ConsensusVector()
    try:
        cm.build_from_sources(sources, alignment=ALIGNMENT_MODULE_RELATIVE)
    finally:
        for s in sources:
            s.close()
    return cm


def _unkeyed_note(cm):
    return next(d for d in cm.alignment_report.diagnostics
                if d.code == MODULE_RELATIVE_UNKEYED)


def test_a_fixed_va_arena_is_aligned_compared_and_counted(tmp_path):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=ARENA),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=ARENA)])
    report = cm.alignment_report
    assert report.method == ALIGNMENT_MODULE_RELATIVE
    assert report.bytes_compared == BASE_KEYED_BYTES + ARENA_PAGES * P
    assert report.bytes_discarded == 0
    note = _unkeyed_note(cm)
    assert note.details["anon_va_keyed_bytes"] == [ARENA_PAGES * P] * 2
    assert note.details["unkeyed_bytes"] == [0, 0]
    # the arena rows carry each dump's OWN (here identical) VA; the secret differs
    slab = next(s for s, _n, v in cm.msl_layout if list(v) == [ARENA, ARENA])
    varying = np.flatnonzero(np.asarray(cm.classifications) != int(ByteClass.INVARIANT))
    assert 0 < len(varying) <= 32
    assert set(varying.tolist()) <= set(range(slab, slab + 32))


def test_the_mixed_case_counts_both_unkeyed_and_anon_keyed_bytes(tmp_path):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=ARENA, mmap_offset=0x20000000),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=ARENA, mmap_offset=0x20000000)])
    note = _unkeyed_note(cm)
    assert note.details == {"unkeyed_bytes": [P, P],
                            "anon_va_keyed_bytes": [ARENA_PAGES * P] * 2}
    assert cm.alignment_report.bytes_compared == BASE_KEYED_BYTES + ARENA_PAGES * P
    assert "left 8192 captured bytes unaligned" in note.message
    assert f"keyed {2 * ARENA_PAGES * P} captured bytes" in note.message


def test_an_arena_at_a_different_va_in_each_member_stays_unkeyed(tmp_path):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=ARENA),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=ARENA + 0x40000000)])
    assert cm.alignment_report.bytes_compared == BASE_KEYED_BYTES
    assert _unkeyed_note(cm).details == {"unkeyed_bytes": [ARENA_PAGES * P] * 2}


def test_every_member_must_have_the_start_not_just_two_of_three(tmp_path):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=ARENA),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=ARENA),
                 _view(tmp_path, "c", 2, base=BASE_C, arena=ARENA + 0x40000000)])
    assert cm.alignment_report.bytes_compared == BASE_KEYED_BYTES
    assert "anon_va_keyed_bytes" not in _unkeyed_note(cm).details


@pytest.mark.parametrize("kw", [{"prot": "---"}, {"prot": "r--"},
                                {"flags": VM_SHARED}])
def test_a_guard_read_only_or_shared_arena_is_never_keyed(tmp_path, kw):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=ARENA, **kw),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=ARENA, **kw)])
    assert cm.alignment_report.bytes_compared == BASE_KEYED_BYTES
    assert "anon_va_keyed_bytes" not in _unkeyed_note(cm).details


def test_without_a_va_identical_anon_vma_the_output_is_the_old_output(tmp_path):
    """The default-unchanged pin, end to end: same bytes, same diagnostic text."""
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=None, mmap_offset=0x20000000),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=None, mmap_offset=0x20000000)])
    report = cm.alignment_report
    assert report.bytes_compared == BASE_KEYED_BYTES
    assert report.bytes_discarded == 2 * P
    assert cm.classification_counts() == {"invariant": BASE_KEYED_BYTES}
    note = _unkeyed_note(cm)
    assert note.details == {"unkeyed_bytes": [P, P]}
    assert note.message == (
        "module_relative alignment left 8192 captured bytes unaligned: anonymous "
        "memory outside heap and module .bss has no ASLR-invariant key across "
        "independent processes")


def test_no_anon_keyed_bytes_and_no_unkeyed_bytes_emits_no_diagnostic(tmp_path):
    cm = _build([_view(tmp_path, "a", 0, base=BASE_A, arena=None),
                 _view(tmp_path, "b", 1, base=BASE_B, arena=None)])
    assert cm.alignment_report.diagnostics == ()


# ---------------------------------------------------------------------------
# Real data: capture v2b (gocryptfs Go arena; OpenSSH has none)
# ---------------------------------------------------------------------------

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
GOCRYPTFS_PIDS = [11970, 12011, 12056]
OPENSSH_PIDS = [11794, 11892, 11848, 11948]
SECRET_LEN = 32
needs_corpus = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")


@pytest.fixture(scope="module")
def corpus_views(tmp_path_factory):
    from memdiver.core.image.context import file_sha256
    lime, isf = CAPTURE_DIR / f"{STEM}.lime", CAPTURE_DIR / f"{STEM}.isf.json"
    sha = file_sha256(lime)
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    out = tmp_path_factory.mktemp("anon_va_views")

    def open_views(pids):
        sources = []
        for pid in pids:
            desc = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=pid, profile=profile)
            src = Vol3LayerSource(desc.write(out / f"{pid}.mdview"))
            src.open()
            sources.append(src)
        return sources
    return open_views


def _gt_bytes_in_slab(cm, pids) -> int:
    """Ground-truth secret bytes (every sidecar frame, 32 B each) inside the compared slab."""
    records = {r["pid"]: r for r in json.loads(
        (CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]}
    total = 0
    for dump, pid in enumerate(pids):
        for frame in records[pid]["frames"]:
            va = int(frame["va"], 16)
            for slab_off, length, vas in cm.msl_layout or []:
                lo, hi = max(va, vas[dump]), min(va + SECRET_LEN, vas[dump] + length)
                total += max(hi - lo, 0)
    return total


@needs_corpus
def test_gocryptfs_go_arena_is_keyed_on_the_real_capture(corpus_views):
    sources = corpus_views(GOCRYPTFS_PIDS)
    try:
        common = va_identical_anon_starts_of(sources)
        keyer = ModuleRelativeKeyer(alignment_vmas(sources[0]), common)
        cm = ConsensusVector()
        cm.build_from_sources(sources, alignment=ALIGNMENT_MODULE_RELATIVE)
    finally:
        for s in sources:
            s.close()
    assert ARENA in common
    assert keyer(ARENA + 0x96000) == "anon:va:0xc000000000:+0x000000096000"
    note = _unkeyed_note(cm)
    keyed, unkeyed = note.details["anon_va_keyed_bytes"], note.details["unkeyed_bytes"]
    print(f"\n[gocryptfs] anon_va_keyed_bytes={keyed} unkeyed_bytes={unkeyed} "
          f"bytes_compared={cm.alignment_report.bytes_compared} "
          f"GT bytes in slab={_gt_bytes_in_slab(cm, GOCRYPTFS_PIDS)}")
    assert all(n > 1 << 20 for n in keyed)              # the 68 MiB arena, captured part
    assert all(n < 4 << 20 for n in unkeyed)            # was 7.2-8.3 MiB before the rule
    # 12011 and 12056 hold the key at the same arena offset; 11970's page is not
    # captured in the other two, so only those two members' 4 occurrences align.
    assert _gt_bytes_in_slab(cm, GOCRYPTFS_PIDS) >= 4 * SECRET_LEN


@needs_corpus
def test_openssh_sessions_have_no_va_identical_anon_vma_so_nothing_changes(corpus_views):
    sources = corpus_views(OPENSSH_PIDS)
    try:
        assert va_identical_anon_starts_of(sources) == frozenset()
        cm = ConsensusVector()
        cm.build_from_sources(sources, alignment=ALIGNMENT_MODULE_RELATIVE)
    finally:
        for s in sources:
            s.close()
    assert "anon_va_keyed_bytes" not in _unkeyed_note(cm).details
    # every ground-truth key byte was already compared before the rule existed
    assert _gt_bytes_in_slab(cm, OPENSSH_PIDS) == 24 * SECRET_LEN


# ---------------------------------------------------------------------------
# parse_key: the keyer's inverse, shared by pointer_alignment / pointer_paths
# ---------------------------------------------------------------------------

def _old_split_key(key):
    head, tail = key.rsplit(":", 1)
    sign = "+" if tail.startswith("+") else ""
    return f"{head}:{sign}", int(tail.lstrip("+"), 16)


def _old_module_path(key):
    body = key[len("mod:"):]
    return body.split(":bss:+", 1)[0] if ":bss:+" in body else body.rsplit(":", 1)[0]


def test_parse_key_inverts_every_keyer_key_like_the_engine_parsers_did():
    from memdiver.core.module_relative import parse_key
    from memdiver.engine import pointer_alignment as pa
    from memdiver.engine import pointer_paths as pp
    vmas = [_avma(BASE_A + off, pages, name, fb, heap) for name, _id, pages, fb, heap, off
            in _BASE_PLAN] + [_anon(ARENA)]
    keyer = ModuleRelativeKeyer(vmas, {ARENA})
    keys = [keyer(v.start + d) for v in vmas for d in (0, 8, P - 8)]
    assert {k.split(":")[0] for k in keys} == {"mod", "heap", "anon"}
    assert any(":bss:+" in k for k in keys)
    for key in keys:
        parsed = parse_key(key)
        assert (parsed.prefix, parsed.offset) == _old_split_key(key) == pa._split_key(key)
        assert parsed.prefix + "{:#014x}".format(parsed.offset) == key
        if key.startswith("mod:"):
            assert parsed.module_path == _old_module_path(key) == pp._module_path(key) == EXE
        else:
            assert parsed.module_path is None
    assert (pp.MODULE_PREFIX, pp.BSS_MARK, pa.MODULE_ROOT_PREFIX) == ("mod:", ":bss:+", "mod:")
