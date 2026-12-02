"""VA -> PA -> image-file offset translation of image views (``image.translate``).

The synthetic image is a real two-segment LiME file (a hole between the
segments) stacked by vol3, with x86-64 page tables built by
:mod:`tests._synthetic_pagetables`, so vol3's own walker and LiME layer run.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from memdiver.app import tools_image as ti
from memdiver.core.image.context import ImageContext, file_sha256
from memdiver.core.image.translate import (
    MAX_TRANSLATE_LENGTH,
    check_range,
    physical_to_file,
    translate_view_range,
    unmapped_stretches,
)
from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests._synthetic_pagetables import (
    PSE,
    RW,
    TABLE,
    P,
    PageTables,
    PhysMemory,
    pte,
    swap_pte,
)

LIME_MAGIC, LIME_HEADER = 0x4C694D45, struct.Struct("<IIQQQ")
SEG_A, HOLE, SEG_B_END = 0x800000, 0x900000, 0x1000000   # [0,8M) captured, [8M,9M) hole
FILE_B = LIME_HEADER.size * 2 + SEG_A                     # file offset of physical 9M

VA_4K = 0x7F0000001000         # -> 0x200000 (segment A)
VA_4K_NEXT = VA_4K + 0x1000    # -> 0x900000 (segment B): a range spanning two pages
VA_HOLE = VA_4K + 0x2000       # -> 0x800000: present but not captured
VA_EMPTY = VA_4K + 0x3000      # no PTE
VA_SWAP = VA_4K + 0x4000       # swap entry: non-present, not empty
VA_2M = 0x7F0000400000         # 2 MiB leaf -> 0x400000
VA_1G = 0x7F0040000000         # 1 GiB leaf -> 0x0
VA_KERNEL = 0xFFFF888000001000  # kernel half -> 0x200000 (no-ISF kernel view)


def _file_offset(pa):
    return LIME_HEADER.size + pa if pa < SEG_A else FILE_B + (pa - HOLE)


def _lime(buf):
    head = LIME_HEADER.pack(LIME_MAGIC, 1, 0, SEG_A - 1, 0)
    tail = LIME_HEADER.pack(LIME_MAGIC, 1, HOLE, SEG_B_END - 1, 0)
    return head + bytes(buf[:SEG_A]) + tail + bytes(buf[HOLE:SEG_B_END])


def _set_pud_leaf(tables, va, pa):
    slot = tables._slot(tables._table_for(va, 1), va, 30)
    tables._put(slot, pa | P | RW | PSE)


@pytest.fixture(scope="module")
def synthetic(tmp_path_factory):
    mem = PhysMemory()
    tables = PageTables(mem)
    tables.map4k(VA_4K, 0x200000)
    tables.map4k(VA_4K_NEXT, 0x900000)
    tables.map4k(VA_HOLE, 0x800000)
    tables.set_pte(VA_SWAP, swap_pte())
    tables.set_pmd(VA_2M, pte(0x400000, P | RW | PSE))
    _set_pud_leaf(tables, VA_1G, 0)
    tables.map4k(VA_KERNEL, 0x200000)
    mem.buf[0x200000:0x200008] = b"HELLO-4K"
    mem.buf[0x900000:0x900008] = b"NEXTPAGE"
    path = tmp_path_factory.mktemp("img") / "synthetic.lime"
    path.write_bytes(_lime(mem.buf))
    return path, tables.root


@pytest.fixture(scope="module")
def image_ctx(synthetic):
    return ImageContext.build(synthetic[0])


class _ProcessStub:
    """A process adapter as far as translation goes: its vol3 paging layer."""

    def __init__(self, layer):
        self.translation_layer = layer


@pytest.fixture(scope="module")
def process(synthetic, image_ctx):
    from volatility3.framework.layers import intel
    ctx, name = image_ctx.context, "proc_translate"
    ctx.config[f"{name}.memory_layer"] = image_ctx.physical_layer
    ctx.config[f"{name}.page_map_offset"] = synthetic[1]
    ctx.add_layer(intel.LinuxIntel32e(ctx, name, name))
    return _ProcessStub(ctx.layers[name])


def _one(image_ctx, adapter, va, length=8):
    return translate_view_range(image_ctx, adapter, va, length)


# -- core: the page-table walk ------------------------------------------------

def test_present_4k_page_maps_to_pa_and_lime_file_offset(synthetic, image_ctx, process):
    [frag] = _one(image_ctx, process, VA_4K + 0x10)
    assert (frag.pa, frag.page_size, frag.present, frag.captured) == (0x200010, 4096, True, True)
    assert frag.image_offset == _file_offset(0x200010)
    raw = synthetic[0].read_bytes()
    assert raw[_file_offset(0x200000):][:8] == b"HELLO-4K"


def test_range_spanning_two_pages_splits_into_two_fragments(image_ctx, process):
    frags = _one(image_ctx, process, VA_4K + 0xFF8, 16)
    assert [(f.va, f.pa, f.size) for f in frags] == [(VA_4K + 0xFF8, 0x200FF8, 8),
                                                     (VA_4K_NEXT, 0x900000, 8)]
    assert frags[1].image_offset == FILE_B   # second LiME segment, after its header


def test_present_page_outside_the_capture_has_no_file_offset(image_ctx, process):
    [frag] = _one(image_ctx, process, VA_HOLE)
    assert (frag.present, frag.pa, frag.captured, frag.image_offset) == (True, 0x800000, False,
                                                                         None)


def test_non_present_pages_are_reported_with_their_reason(image_ctx, process):
    frags = _one(image_ctx, process, VA_EMPTY, 0x2000)
    assert [(f.present, f.reason, f.size) for f in frags] == [
        (False, "empty_entry", 0x1000), (False, "non_present_entry", 0x1000)]
    assert unmapped_stretches(frags) == [
        {"va": hex(VA_EMPTY), "size": 0x1000, "reason": "empty_entry"},
        {"va": hex(VA_SWAP), "size": 0x1000, "reason": "non_present_entry"}]


def test_unmapped_stretches_merge_adjacent_same_reason(image_ctx, process):
    frags = _one(image_ctx, process, 0x100000000000, 0x3000)   # no PML4 entry at all
    assert unmapped_stretches(frags) == [{"va": hex(0x100000000000), "size": 0x3000,
                                          "reason": "empty_entry"}]


def test_2mib_large_page(image_ctx, process):
    [frag] = _one(image_ctx, process, VA_2M + 0x12345)
    assert (frag.pa, frag.page_size) == (0x412345, 2 << 20)


def test_1gib_large_page_crossing_the_capture_hole(image_ctx, process):
    frags = _one(image_ctx, process, VA_1G + SEG_A - 4, 8)
    assert [(f.pa, f.size, f.captured, f.page_size) for f in frags] == [
        (SEG_A - 4, 4, True, 1 << 30), (SEG_A, 4, False, 1 << 30)]


def test_physical_to_file_walks_the_lime_segments(image_ctx):
    pieces = list(physical_to_file(image_ctx.context, image_ctx.physical_layer,
                                   SEG_A - 2, HOLE - SEG_A + 4))
    assert pieces == [(SEG_A - 2, 2, _file_offset(SEG_A - 2), True),
                      (SEG_A, HOLE - SEG_A, None, False),
                      (HOLE, 2, FILE_B, True)]


@pytest.mark.parametrize("va,length,code", [
    (0, 0, "translate_length_out_of_range"),
    (0, MAX_TRANSLATE_LENGTH + 1, "translate_length_out_of_range"),
    (-1, 1, "invalid_translate_address"),
    ((1 << 64) - 1, 2, "invalid_translate_address"),
])
def test_range_refusals(va, length, code):
    with pytest.raises(CapabilityError) as exc:
        check_range(va, length)
    assert exc.value.code == code and exc.value.category is ErrorCategory.INVALID_INPUT


def test_no_isf_kernel_view_uses_the_pakunoda_leaves(synthetic, image_ctx):
    pytest.importorskip("pakunoda")
    from memdiver.core.image.pakunoda_view import NoIsfKernelAdapter
    from memdiver.core.image.view_descriptor import PagingSpec
    adapter = NoIsfKernelAdapter(image_ctx, PagingSpec(pgd_phys=synthetic[1], arch="x86_64",
                                                       va_bits=48))
    frags = translate_view_range(image_ctx, adapter, VA_KERNEL - 4, 8)
    assert [(f.present, f.pa, f.reason) for f in frags] == [
        (False, None, "no_translation"), (True, 0x200000, None)]
    assert frags[1].image_offset == _file_offset(0x200000)


# -- app function + surfaces (physical view of the synthetic LiME) ------------

@pytest.fixture
def physical_view(synthetic, tmp_path):
    image = synthetic[0]
    desc = ViewDescriptor(str(image), file_sha256(image), ViewKind.PHYSICAL)
    return desc.write(tmp_path / "phys.mdview")


def test_app_result_shape(physical_view, synthetic):
    out = ti.image_translate_result(str(physical_view), "0x200000", 8).payload
    assert out["view"] == "physical" and out["pid"] is None and out["va"] == "0x200000"
    assert out["pa"] == "0x200000" and out["image_offset"] == hex(_file_offset(0x200000))
    assert out["present"] is True and out["captured"] is True and out["unmapped"] == []
    assert out["image_path"] == str(synthetic[0]) and out["image_offset_basis"] == "file"
    assert out["fragments"] == [{"va": "0x200000", "pa": "0x200000",
                                 "image_offset": hex(_file_offset(0x200000)), "size": 8,
                                 "page_size": None, "present": True, "captured": True,
                                 "reason": None}]


@pytest.mark.parametrize("va,length,code", [
    ("0x0", MAX_TRANSLATE_LENGTH + 1, "translate_length_out_of_range"),
    ("nope", 1, "invalid_translate_address"),
    (True, 1, "invalid_translate_address"),
])
def test_app_refuses_bad_ranges(physical_view, va, length, code):
    with pytest.raises(CapabilityError) as exc:
        ti.image_translate_result(str(physical_view), va, length)
    assert exc.value.code == code


def test_app_refuses_a_non_view_file(tmp_path):
    junk = tmp_path / "junk.mdview"
    junk.write_text("not a view")
    with pytest.raises(CapabilityError) as exc:
        ti.image_translate_result(str(junk), "0x0")
    assert exc.value.code == "invalid_view_descriptor"
    with pytest.raises(CapabilityError) as exc:
        ti.image_translate_result(str(tmp_path / "missing.mdview"), "0x0")
    assert exc.value.code == "view_not_found"


def test_app_refuses_a_kernel_view_whose_image_has_no_kernel(synthetic, tmp_path, monkeypatch,
                                                              image_ctx):
    from memdiver.core.image.view_descriptor import ProfileRef
    desc = ViewDescriptor(str(synthetic[0]), "ab" * 32, ViewKind.KERNEL,
                          profile=ProfileRef(str(tmp_path / "x.isf.json")))
    view = desc.write(tmp_path / "k.mdview")
    monkeypatch.setattr(ti, "_context_for", lambda *_: image_ctx)   # no profile loaded
    with pytest.raises(CapabilityError) as exc:
        ti.image_translate_result(str(view), "0x0")
    assert exc.value.category is ErrorCategory.UNSUPPORTED


def test_rest_cli_and_mcp_return_the_same_payload(physical_view, monkeypatch, tmp_path, capsys):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    from memdiver.cli import _build_parser, _cmd_image
    expected = ti.image_translate_result(str(physical_view), "0x900000", 4).payload

    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    try:
        client = TestClient(create_app())
        response = client.get("/api/image/translate", params={
            "view_path": str(physical_view), "va": "0x900000", "len": 4})
        assert response.status_code == 200 and response.json() == expected
        too_long = client.get("/api/image/translate", params={
            "view_path": str(physical_view), "va": "0x0", "len": MAX_TRANSLATE_LENGTH + 1})
        assert too_long.status_code == 400
    finally:
        get_settings.cache_clear()

    assert _cmd_image(_build_parser().parse_args(
        ["image", "translate", str(physical_view), "0x900000", "--len", "4"])) == 0
    assert json.loads(capsys.readouterr().out) == expected

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    assert json.loads(tools["image_translate"].fn(view_path=str(physical_view), va="0x900000",
                                                  length=4)) == expected


def test_rest_route_is_read_sandboxed(physical_view, monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(allowed))
    get_settings.cache_clear()
    try:
        response = TestClient(create_app()).get("/api/image/translate", params={
            "view_path": str(physical_view), "va": "0x0"})
        assert response.status_code == 403
    finally:
        get_settings.cache_clear()


def test_view_inside_the_roots_naming_an_image_outside_is_refused(synthetic, monkeypatch,
                                                                    tmp_path):
    """The descriptor's image/ISF must pass the sandbox too, not just ``view_path``."""
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    image = synthetic[0]   # outside ``allowed``
    view = ViewDescriptor(str(image), file_sha256(image), ViewKind.PHYSICAL).write(
        allowed / "outside.mdview")
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(allowed))
    get_settings.cache_clear()
    try:
        response = TestClient(create_app()).get("/api/image/translate", params={
            "view_path": str(view), "va": "0x0"})
        assert response.status_code == 403
    finally:
        get_settings.cache_clear()
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    out = json.loads(tools["image_translate"].fn(view_path=str(view), va="0x0"))
    assert out["code"] == "path.outside_sandbox" and "synthetic.lime" in out["error"]


def test_rest_accepts_length_and_its_len_alias(physical_view, monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    get_settings.cache_clear()
    try:
        client = TestClient(create_app())
        for params in ({"length": 4}, {"len": 4}):
            response = client.get("/api/image/translate", params={
                "view_path": str(physical_view), "va": "0x200000", **params})
            assert response.status_code == 200 and response.json()["length"] == 4
        default = client.get("/api/image/translate", params={
            "view_path": str(physical_view), "va": "0x200000"})
        assert default.json()["length"] == 1
    finally:
        get_settings.cache_clear()


class _CompressedLayer:
    """Stands in for a vol3 non-linear (compressed) segmented layer: AVML, QEMU, ..."""

    @staticmethod
    def make(maps_to):
        from volatility3.framework.layers import segmented

        class Compressed(segmented.NonLinearlySegmentedLayer):
            def _load_segments(self):
                pass

            def _decode_data(self, data, mapped_offset, offset, output_length):
                return data

            def mapping(self, offset, length, ignore_errors=False):
                yield offset, length, maps_to, length, "base"

        return object.__new__(Compressed)


def test_non_linear_segment_is_captured_without_a_file_offset():
    from types import SimpleNamespace
    ctx = SimpleNamespace(layers={"zip": _CompressedLayer.make(maps_to=0x40)})
    assert list(physical_to_file(ctx, "zip", 0x1000, 16)) == [(0x1000, 16, None, True)]


# -- one real check on the published corpus (v2b, gocryptfs) ------------------

def _v2b_stem():
    import os
    root = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
    stem = Path(root) / "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic" if root else None
    if stem is None or not all(Path(f"{stem}{ext}").is_file()
                               for ext in (".lime", ".isf.json", ".vol3_pslist.txt")):
        pytest.skip("set MEMDIVER_SECRETS_CORPUS to the published corpus (v2b .lime + .isf.json)")
    return stem


def _pid_of(pslist: Path, comm: str) -> int:
    for line in pslist.read_text().splitlines():
        cols = line.split("\t")
        if len(cols) > 4 and cols[4] == comm:
            return int(cols[1])
    raise AssertionError(f"{comm} not in {pslist}")


def test_real_v2b_gocryptfs_elf_header_reads_the_same_from_the_file(tmp_path, monkeypatch):
    stem = _v2b_stem()
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    pid = _pid_of(Path(f"{stem}.vol3_pslist.txt"), "gocryptfs")
    opened = ti.image_open_view_result(f"{stem}.lime", "process", pid, f"{stem}.isf.json",
                                       out_path=str(tmp_path / "g.mdview"),
                                       build_profile=False).payload
    from memdiver.core.image.context import adapter_for
    from memdiver.core.image.view_descriptor import read_view_descriptor
    path, desc = read_view_descriptor(opened["view_path"])
    adapter = adapter_for(desc, path)
    main = next(vma for vma in adapter.vmas() if vma.name.endswith("/gocryptfs"))
    out = ti.image_translate_result(opened["view_path"], hex(main.start), 64).payload
    assert out["pid"] == pid and out["present"] and out["captured"] and out["page_size"] == 4096
    with open(f"{stem}.lime", "rb") as image:
        image.seek(int(out["image_offset"], 16))
        from_file = image.read(64)
    assert from_file[:4] == b"\x7fELF" and from_file == adapter.read(main.start, 64)


# -- hex-view coordinates: the server maps the offset the client has (W1) -----

class _ProcessWithRuns(_ProcessStub):
    """The stub plus the runs a process view's hex reader packs into ``"vas"``."""

    def __init__(self, layer, runs):
        super().__init__(layer)
        self._runs = runs

    def runs(self):
        return list(self._runs)


@pytest.fixture
def process_runs(process):
    from memdiver.core.image.run_index import LayerRun, RunState
    return _ProcessWithRuns(process.translation_layer, [
        LayerRun(VA_4K, 0x1000, RunState.CAPTURED),
        LayerRun(VA_HOLE, 0x1000, RunState.FAILED),
        LayerRun(VA_4K + 0x5000, 0x1000, RunState.CAPTURED),
        LayerRun(VA_KERNEL, 0x1000, RunState.CAPTURED),
    ])


def test_vas_offset_maps_to_the_va_of_its_captured_run(process_runs):
    from memdiver.core.image.translate import view_range_to_address
    assert view_range_to_address(process_runs, "vas", 0x10, 8) == (VA_4K + 0x10, 8)
    # Offset 0x1000 is the first byte of the SECOND captured run (the failed page is skipped).
    assert view_range_to_address(process_runs, "vas", 0x1000, 8) == (VA_4K + 0x5000, 8)
    # A selection is cut where the packed stream jumps to the next run.
    assert view_range_to_address(process_runs, "vas", 0xFF0, 0x40) == (VA_4K + 0xFF0, 0x10)


def test_va_offset_is_relative_to_the_first_mapped_address(process_runs):
    from memdiver.core.image.translate import view_range_to_address
    assert view_range_to_address(process_runs, "va", 0x2010, 4) == (VA_4K + 0x2010, 4)


@pytest.mark.parametrize("coordinate,offset,code", [
    ("vas", 0x4000, "translate_offset_out_of_range"),
    ("vas", -1, "translate_offset_out_of_range"),
    ("va", 1 << 64, "translate_offset_out_of_range"),
    ("raw", 0, "invalid_translate_coordinate"),
])
def test_view_offset_refusals(process_runs, coordinate, offset, code):
    from memdiver.core.image.translate import view_range_to_address
    with pytest.raises(CapabilityError) as exc:
        view_range_to_address(process_runs, coordinate, offset, 1)
    assert exc.value.code == code


def test_vas_offset_translates_to_pa_and_file_offset(image_ctx, process_runs):
    from memdiver.core.image.translate import view_range_to_address
    va, length = view_range_to_address(process_runs, "vas", 0x10, 8)
    [frag] = translate_view_range(image_ctx, process_runs, va, length)
    assert (frag.pa, frag.image_offset) == (0x200010, _file_offset(0x200010))


def test_kernel_va_above_2_53_round_trips_exactly(image_ctx, process_runs):
    """A kernel-half VA (> 2^53) stays exact: an int on the server, a hex string on the wire."""
    from memdiver.core.image.translate import view_range_to_address
    va, length = view_range_to_address(process_runs, "vas", 0x2000 + 0x10, 8)
    assert va == VA_KERNEL + 0x10 and va > 2**53
    [frag] = translate_view_range(image_ctx, process_runs, va, length)
    assert frag.to_dict()["va"] == "0xffff888000001010" and frag.pa == 0x200010


def test_app_accepts_a_vas_offset_and_echoes_it(physical_view):
    out = ti.image_translate_result(str(physical_view), offset=SEG_A, coordinate="vas", length=4).payload
    # The physical view packs [0, 8M) then [9M, 16M): packed offset 8M is physical 9M.
    assert out["va"] == hex(HOLE) and out["pa"] == hex(HOLE) and out["image_offset"] == hex(FILE_B)
    assert out["coordinate"] == "vas" and out["offset"] == SEG_A and out["length"] == 4
    assert "coordinate" not in ti.image_translate_result(str(physical_view), "0x0").payload


@pytest.mark.parametrize("kwargs", [
    {},                                         # neither
    {"va": "0x0", "offset": 0, "coordinate": "vas"},   # both
    {"offset": 0},                              # offset without coordinate
])
def test_app_needs_exactly_one_start(physical_view, kwargs):
    with pytest.raises(CapabilityError) as exc:
        ti.image_translate_result(str(physical_view), **kwargs)
    assert exc.value.code == "invalid_translate_address"


def test_rest_cli_and_mcp_accept_a_view_offset(physical_view, monkeypatch, tmp_path, capsys):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    from memdiver.cli import _build_parser, _cmd_image
    expected = ti.image_translate_result(str(physical_view), offset=SEG_A, coordinate="vas",
                                         length=4).payload
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    try:
        response = TestClient(create_app()).get("/api/image/translate", params={
            "view_path": str(physical_view), "offset": SEG_A, "coordinate": "vas", "len": 4})
        assert response.status_code == 200 and response.json() == expected
    finally:
        get_settings.cache_clear()
    assert _cmd_image(_build_parser().parse_args(
        ["image", "translate", str(physical_view), "--offset", str(SEG_A), "--coordinate", "vas",
         "--len", "4"])) == 0
    assert json.loads(capsys.readouterr().out) == expected
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    assert json.loads(tools["image_translate"].fn(view_path=str(physical_view), offset=SEG_A,
                                                  coordinate="vas", length=4)) == expected


def test_real_v2b_gocryptfs_vas_offset_matches_the_hex_view_bytes(tmp_path, monkeypatch):
    """The packed offset the hex view shows translates to the image bytes the hex view reads."""
    stem = _v2b_stem()
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    pid = _pid_of(Path(f"{stem}.vol3_pslist.txt"), "gocryptfs")
    opened = ti.image_open_view_result(f"{stem}.lime", "process", pid, f"{stem}.isf.json",
                                       out_path=str(tmp_path / "g.mdview"),
                                       build_profile=False).payload
    from memdiver.core.image.sources import Vol3LayerSource
    with Vol3LayerSource(Path(opened["view_path"])) as source:
        for offset in (0, 0x1234):
            out = ti.image_translate_result(opened["view_path"], offset=offset, coordinate="vas",
                                            length=32).payload
            assert out["present"] and out["captured"]
            with open(f"{stem}.lime", "rb") as image:
                image.seek(int(out["image_offset"], 16))
                from_file = image.read(out["fragments"][0]["size"])
            assert from_file == source.read_range(offset, len(from_file), "vas")
