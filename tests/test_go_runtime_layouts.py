"""The generated Go runtime layout data and the profiles built from it.

* well-formedness of ``heap/allocators/golang_layouts_data.py``;
* the hand-typed offsets/tables the parser used before the generator
  existed, kept here as an independent oracle the data must reproduce;
* profile collapsing and per-family profile selection on synthetic heaps;
* the generator's pure helpers, and a drift test that regenerates the data
  from local toolchains (opt-in: ``MEMDIVER_GO_TOOLCHAINS=1``).
"""

from __future__ import annotations

import copy
import importlib.util
import os
import shutil
import sys
from pathlib import Path

import pytest

from memdiver.heap.allocators import golang_layouts_data as data
from memdiver.heap.allocators import golang_profiles as gp
from memdiver.heap.allocators import golang_runtime as rt
from tests.test_heap_golang import parse, standard_process

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "tools" / "go_runtime_layouts" / "generate.py"
RECORDS = sorted(data.LAYOUTS.items())
REQUIRED_STRUCTS = ("runtime.mspan", "runtime.heapArena", "runtime.mheap",
                    "runtime.mSpanStateBox", "runtime.mSpanList")


def _generator():
    spec = importlib.util.spec_from_file_location("go_layouts_generate", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# -- the generated module is well-formed --------------------------------------------


def test_covers_go_1_18_to_1_26_on_amd64_and_arm64():
    have = {(gp.release_from_record(r).minor, r["goarch"]) for _k, r in RECORDS}
    assert {(m, a) for m in range(18, 27) for a in ("amd64", "arm64")} <= have
    assert data.TOOLCHAINS == tuple(sorted(data.TOOLCHAINS, key=lambda v: int(v.split(".")[1])))


def test_content_hash_matches_the_data():
    assert _generator().content_hash(data.TOOLCHAINS, data.LAYOUTS) == data.CONTENT_SHA256


@pytest.mark.parametrize("key,record", RECORDS, ids=[k for k, _ in RECORDS])
def test_record_has_every_field_the_parser_reads(key, record):
    assert key == f"{record['go_version']}/{record['goarch']}"
    assert set(REQUIRED_STRUCTS) <= set(record["structs"])
    members = {f[0]: f for f in record["structs"]["runtime.mspan"]["fields"]}
    assert set(gp.MSPAN_MEMBERS.values()) <= set(members)
    layout = gp.release_from_record(record).layout
    assert layout.read_length <= layout.struct_size
    assert record["structs"]["runtime.mSpanStateBox"]["size"] == layout.state.width == 1


@pytest.mark.parametrize("key,record", RECORDS, ids=[k for k, _ in RECORDS])
def test_record_class_tables_are_well_formed(key, record):
    sizes = record["tables"]["class_to_size"]
    npages = record["tables"]["class_to_allocnpages"]
    count = record["constants"]["num_size_classes"]
    assert count == 68 and len(sizes) == len(npages) == count
    assert sizes[0] == 0 and npages[0] == 0
    assert all(a < b for a, b in zip(sizes[1:], sizes[2:])), "class_to_size not monotone"
    assert sizes[-1] == record["constants"]["max_small_size"]
    assert all(n >= 1 and n * rt.PAGE_SIZE >= s for s, n in zip(sizes[1:], npages[1:]))


@pytest.mark.parametrize("key,record", RECORDS, ids=[k for k, _ in RECORDS])
def test_record_constants_match_the_parser(key, record):
    consts = record["constants"]
    assert consts["page_size"] == rt.PAGE_SIZE
    assert consts["max_small_size"] == rt.MAX_SMALL_SIZE
    assert consts["heap_arena_bytes"] == rt.heap_arena_bytes("linux")
    assert (consts["span_state_dead"], consts["span_state_in_use"],
            consts["span_state_manual"]) == (rt.SPAN_DEAD, rt.SPAN_IN_USE, rt.SPAN_MANUAL)
    assert record["ptr_size"] == 8 and record["byte_order"] == "little"


# -- the old hand-typed values, as an independent oracle --------------------------------

HANDWRITTEN_CLASS_TO_SIZE = (
    0, 8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224,
    240, 256, 288, 320, 352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896,
    1024, 1152, 1280, 1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456,
    4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728, 10240, 10880,
    12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264,
    28672, 32768)
HANDWRITTEN_CLASS_TO_ALLOCNPAGES = (
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 2, 1, 2, 1, 3, 2, 3, 1, 3, 2, 3, 4, 5,
    6, 1, 7, 6, 5, 4, 3, 5, 7, 2, 9, 7, 5, 8, 3, 10, 7, 4)
F = gp.Field
#: ``(freeindex, nelems, allocBits, allocCount, spanclass, state, elemsize, limit)``
HANDWRITTEN_LAYOUTS = {
    18: (F(48, 8), F(56, 8), F(72, 8), F(96, 2), F(98, 1), F(99, 1), F(104, 8), F(112, 8)),
    21: (F(48, 8), F(56, 8), F(72, 8), F(104, 2), F(106, 1), F(107, 1), F(112, 8), F(120, 8)),
    22: (F(48, 2), F(50, 2), F(64, 8), F(96, 2), F(98, 1), F(99, 1), F(104, 8), F(112, 8)),
}
HANDWRITTEN_FAMILIES = {18: 18, 19: 18, 20: 18, 21: 21, 22: 22, 23: 22, 24: 22, 25: 22,
                        26: 22}
HANDWRITTEN_GEOMETRY = {18: "legacy", 21: "legacy", 22: "allocheaders", 25: "allocheaders",
                        26: "greentea"}


@pytest.mark.parametrize("key,record", RECORDS, ids=[k for k, _ in RECORDS])
def test_generated_data_reproduces_the_handwritten_profiles(key, record):
    release = gp.release_from_record(record)
    assert release.classes.to_size == HANDWRITTEN_CLASS_TO_SIZE
    assert release.classes.to_allocnpages == HANDWRITTEN_CLASS_TO_ALLOCNPAGES
    assert release.layout.field_key[:8] == HANDWRITTEN_LAYOUTS[HANDWRITTEN_FAMILIES[release.minor]]
    assert (release.layout.start_addr, release.layout.npages) == (F(24, 8), F(32, 8))
    if release.minor in HANDWRITTEN_GEOMETRY:
        assert release.geometry.value == HANDWRITTEN_GEOMETRY[release.minor]


def test_module_level_tables_come_from_the_data():
    assert rt.CLASS_TO_SIZE == HANDWRITTEN_CLASS_TO_SIZE
    assert rt.CLASS_TO_ALLOCNPAGES == HANDWRITTEN_CLASS_TO_ALLOCNPAGES
    assert rt.NUM_SIZE_CLASSES == 68 and rt.MAX_READ_LENGTH == 128


# -- profiles ----------------------------------------------------------------------------


def test_profile_families():
    summary = [(p.name, p.min_minor, p.max_minor, p.geometry.value, p.layout.name)
               for p in rt.PROFILES]
    assert summary == [
        ("go1.18-1.20", 18, 20, "legacy", "go1.18-1.20"),
        ("go1.21", 21, 21, "legacy", "go1.21"),
        ("go1.22-1.25", 22, 25, "allocheaders", "go1.22-1.26"),
        ("go1.26", 26, 99, "greentea", "go1.22-1.26"),
    ]
    assert all(p.arches == ("amd64", "arm64") for p in rt.PROFILES)


def test_identical_releases_collapse_and_a_changed_one_splits():
    base = copy.deepcopy(data.LAYOUTS["go1.22.12/amd64"])
    twin = {**copy.deepcopy(base), "go_version": "go1.23.0"}
    profiles = gp.build_profiles({"a": base, "b": twin})
    assert [(p.name, p.versions) for p in profiles] == [("go1.22-1.23",
                                                        ("go1.22.12", "go1.23.0"))]
    moved = copy.deepcopy(twin)
    fields = moved["structs"]["runtime.mspan"]["fields"]
    moved["structs"]["runtime.mspan"]["fields"] = tuple(
        (n, o + 8 if n == "limit" else o, s, t) for n, o, s, t in fields)
    assert [p.name for p in gp.build_profiles({"a": base, "b": moved})] == ["go1.22", "go1.23"]


def test_profile_carries_its_size_classes():
    assert all(p.classes == rt.DEFAULT_CLASSES for p in rt.PROFILES)


def test_unexpected_geometry_constant_fails_loudly():
    record = copy.deepcopy(data.LAYOUTS["go1.26.0/amd64"])
    record["structs"]["runtime.spanInlineMarkBits"]["size"] = 192
    with pytest.raises(ValueError, match="spanInlineMarkBits"):
        gp.release_from_record(record)


@pytest.mark.parametrize("profile", rt.PROFILES, ids=lambda p: p.name)
def test_validation_picks_each_family(tmp_path, profile):
    """A synthetic heap of each family, no buildinfo: validation must find it."""
    proc = standard_process(profile.layout, version=None, geometry=profile.geometry)
    heap = parse(proc.write(tmp_path / "go.msl"))
    # >= 5: under green tea the NELEMS_MISMATCH decoy (63 x 128 B) is a valid span.
    assert heap.profile is profile and len(heap.spans) >= 5


@pytest.mark.parametrize("version", sorted({r["go_version"] for _k, r in RECORDS}))
def test_version_default_is_the_family_that_validates(tmp_path, version):
    profile = rt.profile_for_minor(rt.go_minor(version))
    proc = standard_process(profile.layout, version=version, geometry=profile.geometry)
    heap = parse(proc.write(tmp_path / "go.msl"))
    assert heap.profile is profile and heap.go_version == version
    assert version in profile.versions


# -- arena hints ---------------------------------------------------------------------------


def test_arena_hints_are_per_arch():
    assert rt.is_arena_hint(0xC0_0000_0000, "amd64")
    assert rt.is_arena_hint(0x40_0000_0000, "arm64")
    assert not rt.is_arena_hint(0x40_0000_0000, "amd64")
    assert not rt.is_arena_hint(0xC0_0000_0000, "arm64")
    assert rt.is_arena_hint(0x40_0000_0000) and rt.is_arena_hint(0x7F_C0_0000_0000)


def test_go126_records_note_the_randomized_heap_base():
    flags = {r["go_version"]: r["experiments"]["randomizedheapbase"] for _k, r in RECORDS}
    assert flags["go1.26.0"] and not any(v for k, v in flags.items() if k != "go1.26.0")


# -- generator helpers ----------------------------------------------------------------------


def test_newest_patch_per_minor_wins():
    gen = _generator()
    tcs = [gen.Toolchain(Path(f"/x/{v}"), Path("/x"), v)
           for v in ("go1.24.3", "go1.24.13", "go1.22.2", "go1.24.6", "devel")]
    assert [t.version for t in gen.newest_per_minor(tcs)] == ["go1.22.2", "go1.24.13"]


def test_render_is_deterministic_and_round_trips():
    gen = _generator()
    shuffled = dict(reversed(list(data.LAYOUTS.items())))
    text = gen.render(shuffled)
    assert text == gen.render(dict(data.LAYOUTS))
    assert text.startswith('"""GENERATED by tools/go_runtime_layouts/generate.py')
    namespace: dict = {}
    exec(compile(text, "generated", "exec"), namespace)  # noqa: S102 - our own output
    assert namespace["LAYOUTS"] == data.LAYOUTS
    assert namespace["CONTENT_SHA256"] == data.CONTENT_SHA256


def _drift_skip_reason():
    if os.environ.get("MEMDIVER_GO_TOOLCHAINS") != "1":
        return "set MEMDIVER_GO_TOOLCHAINS=1 to regenerate from local Go toolchains"
    if shutil.which("go") is None:
        return "no `go` on PATH"
    return None


@pytest.mark.skipif(_drift_skip_reason() is not None, reason=str(_drift_skip_reason()))
def test_committed_data_matches_a_fresh_generation(tmp_path):
    out = tmp_path / "golang_layouts_data.py"
    assert _generator().main(["--output", str(out)]) == 0
    fresh: dict = {}
    exec(compile(out.read_text(), str(out), "exec"), fresh)  # noqa: S102 - our own output
    assert fresh["TOOLCHAINS"] == data.TOOLCHAINS, "different toolchains installed locally"
    assert fresh["LAYOUTS"] == data.LAYOUTS, "Go runtime layouts drifted: rerun generate.py"
    assert out.read_text() == Path(data.__file__).read_text()
