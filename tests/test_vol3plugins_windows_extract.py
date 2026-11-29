"""``memdiver.extract`` / ``memdiver.discover`` on a Windows x64 image (``windows_msl``).

Fake Volatility objects only (no image): the VAD kind -> RegionType mapping, the honest
page states (Captured where the layer translates, Failed elsewhere), a slice written from a
fake process layer and read back, the Windows refusals (``group_needs_linux``), discover
building its dump paths from extracted slices, and the Linux path left untouched.
"""
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import exceptions  # noqa: E402

from memdiver.vol3plugins.memdiver import discover as DI  # noqa: E402
from memdiver.vol3plugins.memdiver import extract as EX  # noqa: E402
from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import windows_msl as WM  # noqa: E402
from memdiver.vol3plugins.memdiver import windows_scope as WS  # noqa: E402

PAGE = WM.PAGE_SIZE


def _plugin(cls, config, context):
    """``cls`` without a vol config tree (the same trick as the per-plugin tests)."""
    sub = type("_" + cls.__name__, (cls,), {
        "__init__": lambda self, cfg, ctx: setattr(self, "_t", (cfg, ctx)),
        "config": property(lambda self: self._t[0]),
        "context": property(lambda self: self._t[1])})
    return sub(config, context)


def _rows(grid):
    rows = []
    grid.populate(lambda node, acc: rows.append(node.values) or True, None)
    return rows


# --------------------------------------------------------------------------- fakes


class FakeLayer(object):
    """A process layer: ``pages`` maps a page VA to its 4 KiB of bytes (others invalid)."""

    def __init__(self, pages):
        self.pages = dict(pages)

    def mapping(self, offset, length, ignore_errors=False):
        page = offset - offset % PAGE
        while page < offset + length:
            if page in self.pages:
                yield page, PAGE, page, PAGE, "phys"
            page += PAGE

    def read(self, offset, length, pad=False):
        out = bytearray()
        while length > 0:
            page = offset - offset % PAGE
            if page not in self.pages:
                raise exceptions.InvalidAddressException("fake", offset, "unmapped")
            chunk = min(length, page + PAGE - offset)
            out += self.pages[page][offset - page:offset - page + chunk]
            offset, length = offset + chunk, length - chunk
        return bytes(out)


HEAP, STACK, IMAGE = 0x10000, 0x40000, 0x7FF000000000


def _target(name="ssh.exe", pid=9212):
    regions = [
        WS.Region(HEAP, 3 * PAGE, WS.KIND_HEAP, True),
        WS.Region(STACK, 2 * PAGE, WS.KIND_STACK, True),
        WS.Region(IMAGE, 4 * PAGE, WS.KIND_IMAGE, False, r"\Windows\ssh.exe",
                  spans=[(IMAGE + 2 * PAGE, PAGE)]),
    ]
    peb = SimpleNamespace(ImageBaseAddress=IMAGE)
    proc = SimpleNamespace(get_peb=lambda: peb, InheritedFromUniqueProcessId=4,
                           Pcb=SimpleNamespace(DirectoryTableBase=0x1AD000))
    return process_scope.Target("proc_layer", [], pid, name, "process:%d" % pid,
                                regions=regions, process=proc)


def _layer():
    pages = {HEAP: b"\x11" * PAGE, HEAP + 2 * PAGE: b"\x22" * PAGE, STACK: b"\x33" * PAGE}
    pages.update((IMAGE + i * PAGE, bytes([0x40 + i]) * PAGE) for i in range(4))
    return FakeLayer(pages)


# --------------------------------------------------------------------------- pure helpers


@pytest.mark.parametrize("kind,name", [
    (WS.KIND_HEAP, "HEAP"), (WS.KIND_STACK, "STACK"), (WS.KIND_IMAGE, "IMAGE"),
    (WS.KIND_MAPPED, "MAPPED_FILE"), (WS.KIND_PRIVATE, "ANONYMOUS"),
    (WS.KIND_SHARED, "SHARED_MEM"), ("weird", "UNKNOWN")])
def test_region_kind_maps_to_the_msl_region_type(kind, name):
    from memdiver.msl.enums import RegionType
    assert WM.region_type_name(kind) == name
    assert getattr(RegionType, name) is not None


def test_image_region_is_cut_at_its_writable_sections():
    image = WS.Region(0x1000, 5 * PAGE, WS.KIND_IMAGE, False, "x.dll",
                      spans=[(0x1000 + 3 * PAGE, PAGE), (0x1000 + PAGE, PAGE)])
    assert WM.region_pieces(image) == [
        (0x1000, PAGE, False), (0x1000 + PAGE, PAGE, True), (0x1000 + 2 * PAGE, PAGE, False),
        (0x1000 + 3 * PAGE, PAGE, True), (0x1000 + 4 * PAGE, PAGE, False)]
    heap = WS.Region(0x9000, PAGE, WS.KIND_HEAP, True)
    assert WM.region_pieces(heap) == [(0x9000, PAGE, True)]


def test_page_states_capture_only_whole_translated_pages():
    runs = [(0x1000, PAGE), (0x3000, PAGE // 2)]   # page 2 half-covered: not captured
    assert list(WM.page_states(0x1000, 3, runs, 0, 1)) == [0, 1, 1]


def test_chunk_reader_streams_captured_pages_in_order():
    layer = _layer()
    states = WM.page_states(HEAP, 3, WM.layer_runs(layer, HEAP, 3 * PAGE), 0, 1)
    spans = WM.captured_spans(HEAP, states, 0)
    assert spans == [(0, HEAP, PAGE), (PAGE, HEAP + 2 * PAGE, PAGE)]
    data = WM.chunk_reader(layer.read, spans)(PAGE - 2, 4)
    assert data == b"\x11\x11\x22\x22"


def test_merged_runs_join_contiguous_pieces():
    assert WM.merged_runs([(0, 4), (4, 4), (12, 4)]) == [(0, 8), (12, 4)]


def test_thread_entries_skip_unreadable_and_keep_main_first():
    contexts = [(7692, None, True), (232, (0x5A00, 0, 0x7FFC), False), (None, (1, 2, 3), False)]
    assert WM.thread_entries(contexts) == [(232, (0x5A00, 0, 0x7FFC), False), (0, (1, 2, 3), False)]


def test_image_identity_never_hashes(tmp_path):
    image = tmp_path / "win.raw"
    image.write_bytes(b"x" * 10)
    fields = WM.image_identity(str(image))
    assert fields["image"] == "win.raw" and fields["image_size"] == "10"
    assert fields["image_id"] == WM.IMAGE_ID_NOTE and "sha256" not in "".join(fields)


# --------------------------------------------------------------------------- the writer


def test_written_slice_reads_back_with_types_states_threads(tmp_path, monkeypatch):
    from memdiver.msl.enums import OSType, PageState, RegionType, TC_FLAG_CURRENT
    from memdiver.msl.writer import CapBit
    from memdiver.msl.reader import MslReader

    monkeypatch.setattr(WS, "process_thread_contexts", lambda ctx, k, proc: [
        (100, (STACK + 0x800, STACK + 0x900, IMAGE + 0x10), True), (101, None, False),
        (102, (STACK + 0x100, 0, IMAGE + 0x20), False)])
    context = SimpleNamespace(layers={"proc_layer": _layer()})
    image = tmp_path / "win.raw"
    image.write_bytes(b"\0" * 64)
    out = tmp_path / "ssh.exe.9212.msl"
    result = WM.write_process_msl(context, "kernel", _target(), str(out), str(image), True)
    assert result["regions_written"] == 5 and result["thread_contexts"] == 2
    assert result["modules_written"] == 1
    with MslReader(out) as reader:
        header = reader.file_header
        assert (header.os_type, header.pid) == (int(OSType.WINDOWS), 9212)
        assert header.cap_bitmap & CapBit.PAGE_STATES_INFERRED
        regions = sorted(reader.collect_regions(), key=lambda r: r.base_addr)
        threads = reader.collect_thread_contexts()
        (provenance,) = reader.collect_import_provenance()
        identity = reader.collect_process_identity()
    assert [(r.base_addr, r.region_type) for r in regions] == [
        (HEAP, int(RegionType.HEAP)), (STACK, int(RegionType.STACK)),
        (IMAGE, int(RegionType.IMAGE)), (IMAGE + 2 * PAGE, int(RegionType.IMAGE)),
        (IMAGE + 3 * PAGE, int(RegionType.IMAGE))]
    assert [int(s) for s in regions[0].page_states] == [
        int(PageState.CAPTURED), int(PageState.FAILED), int(PageState.CAPTURED)]
    assert all(int(s) != int(PageState.UNMAPPED) for r in regions for s in r.page_states)
    assert [r.protection & 0x2 for r in regions[2:]] == [0, 0x2, 0]
    assert [t.thread_id for t in threads] == [100, 102]
    assert threads[0].flags & TC_FLAG_CURRENT and not threads[1].flags & TC_FLAG_CURRENT
    assert "image=win.raw" in provenance.note and "pid=9212" in provenance.note
    assert "image_size=64" in provenance.note and "os=windows" in provenance.note
    assert identity and identity[0].exe_path == r"\Windows\ssh.exe"


def test_unreadable_vad_tree_is_an_error_not_an_empty_slice(tmp_path):
    target = _target()
    target.regions = None
    with pytest.raises(ValueError):
        WM.write_process_msl(SimpleNamespace(layers={"proc_layer": _layer()}), None, target,
                             str(tmp_path / "x.msl"), None)
    assert not (tmp_path / "x.msl").exists()


# --------------------------------------------------------------------------- extract plugin


@pytest.fixture()
def windows(monkeypatch, tmp_path):
    """A Windows image whose selection yields fake targets; records what is written."""
    targets = {9212: _target(pid=9212), 796: _target(pid=796)}
    walked = []
    monkeypatch.setattr(process_scope, "is_windows_image", lambda ctx, cfg: True)
    monkeypatch.setattr(process_scope, "selected_tasks",
                        lambda *a, **k: walked.append(a) or [])

    def selection(ctx, cfg, pids=(), comms=(), wanted=None):
        found = [targets[p] for p in pids if p in targets]
        if comms:
            found = [t for t in targets.values() if WS.name_matches(t.name, comms)]
        return found, sorted(set(pids) - set(targets)), []
    monkeypatch.setattr(process_scope, "windows_selection", selection)
    monkeypatch.setattr(process_scope, "windows_kernel_name", lambda ctx, cfg: "kernel")
    monkeypatch.setattr(EX, "windows_image_path", lambda ctx, cfg: None)
    writes = []

    def write(ctx, kernel, target, out, image, threads=False):
        writes.append((target.pid, out, kernel, threads))
        with open(out, "wb") as handle:
            handle.write(b"msl")
        return {"regions_written": 3}
    monkeypatch.setattr(EX.windows_msl, "write_process_msl", write)
    image_layer = SimpleNamespace(metadata={}, dependencies=[], config={})
    return SimpleNamespace(writes=writes, walked=walked, tmp=tmp_path,
                           context=SimpleNamespace(layers={"primary": image_layer}))


def test_windows_extract_writes_one_slice_per_process(windows):
    rows = _rows(_plugin(EX.Extract, {"pid": [9212, 796, 5], "threads": True,
                                      "out_dir": str(windows.tmp)}, windows.context).run())
    assert [(r[0], r[1], r[2]) for r in rows] == [
        ("refused", "pid_not_found", 5), ("written", "-", 796), ("written", "-", 9212)]
    assert rows[2][4].endswith("ssh.exe.9212.msl") and rows[2][5] == 3
    assert [(p, k, t) for p, _o, k, t in windows.writes] == [(796, "kernel", True),
                                                            (9212, "kernel", True)]
    assert not windows.walked   # never the Linux task walk


def test_windows_extract_refuses_group(windows):
    (row,) = _rows(_plugin(EX.Extract, {"pid": [9212, 796], "group": True,
                                        "out_dir": str(windows.tmp)}, windows.context).run())
    assert list(row[:2]) == ["refused", EX.GROUP_NEEDS_LINUX]
    assert not windows.writes


def test_windows_extract_never_overwrites(windows):
    existing = windows.tmp / "ssh.exe.9212.msl"
    existing.write_bytes(b"keep")
    (row,) = _rows(_plugin(EX.Extract, {"pid": [9212], "out": str(existing)},
                           windows.context).run())
    assert list(row[:2]) == ["refused", "output_exists"] and existing.read_bytes() == b"keep"


def test_windows_extract_without_kernel_symbols_is_no_kernel(windows, monkeypatch):
    monkeypatch.setattr(process_scope, "windows_selection", lambda *a, **k: None)
    (row,) = _rows(_plugin(EX.Extract, {"pid": [9212], "out_dir": str(windows.tmp)},
                           windows.context).run())
    assert list(row[:2]) == ["refused", process_scope.NO_WINDOWS_KERNEL]


def test_windows_extract_failure_is_a_named_row(windows, monkeypatch):
    def broken(*a, **k):
        raise ValueError("pid 9212: the VAD tree is unreadable")
    monkeypatch.setattr(EX.windows_msl, "write_process_msl", broken)
    (row,) = _rows(_plugin(EX.Extract, {"pid": [9212], "out_dir": str(windows.tmp)},
                           windows.context).run())
    assert list(row[:2]) == ["refused", EX.EXTRACT_FAILED]


def test_linux_extract_still_walks_tasks(monkeypatch, tmp_path):
    """Not Windows: the Linux path (``selected_tasks`` + MemDiver's image view) is used."""
    monkeypatch.setattr(process_scope, "is_windows_image", lambda ctx, cfg: False)
    monkeypatch.setattr(EX.windows_msl, "write_process_msl",
                        lambda *a, **k: pytest.fail("Windows writer on a Linux image"))
    walked = []
    monkeypatch.setattr(process_scope, "selected_tasks",
                        lambda ctx, k, pids=None, comms=None: walked.append(pids) or [])
    image = tmp_path / "image.lime"
    image.write_bytes(b"\0")
    layers = {"kl": SimpleNamespace(dependencies=["base"], config={}, metadata={}),
              "base": SimpleNamespace(dependencies=[], metadata={},
                                      config={"location": image.as_uri()})}
    context = SimpleNamespace(
        layers=layers, modules={"kernel": SimpleNamespace(layer_name="kl",
                                                          symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={})})
    (row,) = _rows(_plugin(EX.Extract, {"kernel": "kernel", "pid": [10],
                                        "out_dir": str(tmp_path)}, context).run())
    assert walked == [[10]] and list(row[:2]) == ["refused", "pid_not_found"]


# --------------------------------------------------------------------------- discover plugin


def test_windows_groups_pid_group_or_one_per_name():
    assert DI.windows_groups([1, 2], ["a"]) == [([1, 2], [])]
    assert DI.windows_groups(None, ["a", "b", "a"]) == [([], ["a"]), ([], ["b"])]


def _discover(windows, monkeypatch, config):
    from memdiver.app import tools_discover
    seen = []

    def produce(on_progress=None, **call):
        import os
        seen.append(dict(call, exists=[os.path.isfile(p) for p in call.get("dump_paths", [])]))
        return SimpleNamespace(payload={"members": [], "verdict": "none_proven",
                                        "verdict_reason": "fake",
                                        "differential": {"mode": "dumps"}})
    monkeypatch.setattr(tools_discover, "discover_keys_result", produce)
    config = dict({"primary": "primary"}, **config)
    rows = _rows(_plugin(DI.Discover, config, windows.context).run())
    return rows, seen


def test_windows_discover_runs_dump_mode_over_extracted_slices(windows, monkeypatch):
    rows, seen = _discover(windows, monkeypatch, {"pid": [9212, 796]})
    (call,) = seen
    names = [p.rsplit("/", 1)[1] for p in call["dump_paths"]]
    assert names == ["ssh.exe.796.msl", "ssh.exe.9212.msl"] and all(call["exists"])
    assert "image_path" not in call and "pids" not in call
    assert [r[0] for r in rows] == ["verdict"] and rows[0][2] == "dumps"
    assert all(not __import__("os").path.exists(p) for p in call["dump_paths"])  # cleaned
    assert [t for _p, _o, _k, t in windows.writes] == [False, False]


def test_slice_members_get_their_process_pid_and_name(tmp_path):
    path = str(tmp_path / "ssh.exe.796.msl")
    payload = {"members": [{"pid": 0, "path": path, "comm": None, "process_pid": None},
                           {"pid": 1, "path": "/other.msl", "process_pid": None}]}
    DI.label_slice_members(payload, {path: (796, "ssh.exe")})
    assert payload["members"][0]["process_pid"] == 796
    assert payload["members"][0]["comm"] == "ssh.exe"
    assert payload["members"][1]["process_pid"] is None
    rows = DI.key_rows({"members": [dict(payload["members"][0], proven=[
        {"va": 0x10, "length": 32, "role": "k", "chain": "c"}])],
        "differential": {"mode": "dumps"}})
    assert (rows[0][3], rows[0][4]) == (796, "ssh.exe")


def test_windows_discover_too_few_members(windows, monkeypatch):
    rows, seen = _discover(windows, monkeypatch, {"pid": [9212, 5]})
    assert not seen and [list(r[:2]) for r in rows] == [["refused", "too_few_dumps"]]


def test_windows_discover_refuses_group(windows, monkeypatch):
    rows, seen = _discover(windows, monkeypatch, {"group": 0})
    assert not seen and [list(r[:2]) for r in rows] == [["refused", EX.GROUP_NEEDS_LINUX]]


def test_windows_discover_ignores_include_parent_with_a_warning(windows, monkeypatch, caplog):
    rows, seen = _discover(windows, monkeypatch, {"pid": [9212, 796], "include_parent": True})
    assert len(seen) == 1 and DI.INCLUDE_PARENT_NEEDS_LINUX in caplog.text


def test_windows_discover_without_kernel_symbols(windows, monkeypatch):
    monkeypatch.setattr(process_scope, "windows_selection", lambda *a, **k: None)
    rows, seen = _discover(windows, monkeypatch, {"pid": [9212, 796]})
    assert not seen and [list(r[:2]) for r in rows] == [["refused",
                                                         process_scope.NO_WINDOWS_KERNEL]]


def test_linux_discover_keeps_the_image_call(monkeypatch, tmp_path):
    """Not Windows: the producer gets ``image_path`` + the selection, no slices."""
    monkeypatch.setattr(process_scope, "is_windows_image", lambda ctx, cfg: False)
    monkeypatch.setattr(DI, "extract_slices", lambda *a, **k: pytest.fail("Windows path"))
    image = tmp_path / "image.lime"
    image.write_bytes(b"\0")
    layers = {"kl": SimpleNamespace(dependencies=["base"], config={}, metadata={}),
              "base": SimpleNamespace(dependencies=[], metadata={},
                                      config={"location": image.as_uri()})}
    context = SimpleNamespace(
        layers=layers, modules={"kernel": SimpleNamespace(layer_name="kl",
                                                          symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={})})
    windows = SimpleNamespace(context=context)
    _rows_, seen = _discover(windows, monkeypatch, {"kernel": "kernel", "primary": "kl",
                                                    "pid": [1, 2]})
    (call,) = seen
    assert call["image_path"] == str(image) and call["pids"] == [1, 2]
    assert "dump_paths" not in call
