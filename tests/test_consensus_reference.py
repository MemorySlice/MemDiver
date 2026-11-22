"""Ground-truthed reference checks across two independent allocator families."""

import asyncio
import importlib
import json
import struct
import sys
from pathlib import Path
from time import perf_counter

import pytest
from fastapi.testclient import TestClient

from memdiver.api.main import create_app
from memdiver.app.composition import build_tool_session
from memdiver.app.tools_consensus import aligned_window_from_vector
from memdiver.app.tools_consensus_reference import reference_check_result, reference_rows_result
from memdiver.core.dump_source import open_dump
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.consensus_reference import ReferenceRow, compare_reference, eligible_rows
from memdiver.engine.consensus_service import build_consensus
from memdiver.heap.memory import VaMemory
from memdiver.msl.enums import ArchType, OSType, PageState, RegionType, SourceFormat
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import ModuleEntrySpec, MslWriter
from tests.test_heap_golang import ARENA, ARENA_SIZE, META, META_SIZE, SynthGoProcess, buildinfo, small

PAGE = 4096
FIELD = 9  # Propagation scans aligned words. Roots pair both objects separately.
EXPECTED = [
    "same_target_and_offset", "same_target_and_offset", "points_elsewhere",
    "different_offset", "null",
]
OPTIONS = {"propagate": True, "align_by": "module_relative", "allocator": "off"}


def _write_process(path, regions, modules):
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64, imported=True)
    writer.add_import_provenance(source_format=SourceFormat.OTHER, tool_name="memdiver",
                                 note="physical-image extraction", orig_file_size=0)
    vas = []
    for base, data, kind, name in regions:
        writer.add_memory_region(base, data, region_type=kind)
        vas.append(MslVasEntry(base, len(data), 3, kind, name))
    writer.add_vas_map(vas)
    writer.add_module_list_index([ModuleEntrySpec(base, PAGE, name) for base, name in modules])
    writer.write()
    return str(path)


def _ptmalloc_capture(path, index):
    app = 0x410000 + index * 0x10000
    heap = 0x600000 + index * 0x20000
    libc = 0x900000 + index * 0x40000
    data = bytearray(PAGE)
    if index:
        # Unrelated leading allocation shifts object starts within the heap.
        struct.pack_into("<Q", data, 8, 0x31)
    first = 0x30 if index else 0
    for offset, fill in [(first, b"S"), (first + 0x50, b"T"), (first + 0xA0, b"T")]:
        struct.pack_into("<Q", data, offset + 8, 0x51)
        data[offset + 16:offset + 0x50] = fill * 0x40
    end = first + 0xF0
    struct.pack_into("<Q", data, end + 8, (PAGE - end) | 1)
    source, target, twin = (heap + first + off for off in (16, 0x60, 0xB0))
    value = [target + 5, target + 5, twin + 5, target + 13, 0][index]
    struct.pack_into("<Q", data, source - heap + FIELD, value)
    roots = bytearray(PAGE)
    struct.pack_into("<QQQ", roots, 0x20, source, target, twin)
    exe, lib = "/usr/bin/order-book", "/usr/lib/x86_64-linux-gnu/libc.so.6"
    _write_process(path, [(app, bytes(roots), RegionType.IMAGE, exe),
                          (heap, bytes(data), RegionType.HEAP, "[heap]"),
                          (libc, bytes(PAGE), RegionType.IMAGE, lib)], [(app, exe), (libc, lib)])
    return str(path), source, target


def _go_capture(path, index):
    proc = SynthGoProcess()
    start = ARENA + (2 + 2 * index) * 0x2000
    proc.add(small(start, 10, freeindex=3, alloc_count=3), bits=b"\x07" + bytes(7))
    source, target, twin = start, start + 128, start + 256
    proc.arena[target - ARENA:twin - ARENA + 128] = b"T" * 256
    value = [target + 5, target + 5, twin + 5, target + 13, 0][index]
    struct.pack_into("<Q", proc.arena, source - ARENA + FIELD, value)
    app = 0x410000 + index * 0x10000
    exe = "/usr/bin/go-order-book"
    roots = bytearray(PAGE)
    roots[0x110:0x150] = buildinfo(proc.version).ljust(64, b"\0")
    struct.pack_into("<QQQ", roots, 0x20, source, target, twin)
    _write_process(path, [(app, bytes(roots), RegionType.IMAGE, exe),
                          (ARENA, bytes(proc.arena), 0, ""),
                          (META, bytes(proc.meta), 0, "")], [(app, exe)])
    return str(path), source, target


@pytest.fixture(scope="module", params=[_ptmalloc_capture, _go_capture], ids=["ptmalloc2", "go"])
def family(request, tmp_path_factory):
    root = tmp_path_factory.mktemp("reference")
    captures = [request.param(root / f"orders-{i}.msl", i) for i in range(len(EXPECTED))]
    return tuple(zip(*captures))


def _selection(page, source, target):
    by_va = {row["members"][0]["va"]: row["slab_offset"] for row in page["rows"]}
    return {"build_id": page["build_id"], "source_row": by_va[hex(source)],
            "target_row": by_va[hex(target)], "byte_offset": FIELD}


def test_ground_truth_against_aligned_byte_diff(family, record_property):
    paths, sources, targets = family
    cm = build_consensus(paths, propagate=True, alignment="module_relative", allocator="off",
                         key_material=None)
    started = perf_counter()
    page = reference_rows_result(consensus=cm)
    args = _selection(page, sources[0], targets[0])
    result = reference_check_result(consensus=cm, **args)
    record_property("reference_rows_and_check_ms", (perf_counter() - started) * 1000)
    assert result["observed_members"] == result["total_members"] == len(EXPECTED)
    assert [member["status"] for member in result["members"]] == EXPECTED
    assert [member["target_offset"] for member in result["members"]] == [5, 5, None, 13, None]
    for index, member in enumerate(result["members"]):
        assert member["source"]["va"] == hex(sources[index] + FIELD)
        assert member["expected_target"]["va"] == hex(targets[index])
        assert result["members"][index]["source"]["offset"] is not None
    for row_id in (args["source_row"], args["target_row"]):
        assert " -> " not in next(row["label"] for row in page["rows"] if row["slab_offset"] == row_id)

    started = perf_counter()
    for index in range(1, len(EXPECTED)):
        diff = aligned_window_from_vector(
            cm, slab_offset=args["source_row"] + FIELD, length=8, dumps=[0, index],
            session=build_tool_session(),
        )
        assert max(diff["variants"]) == 2
    record_property("four_pairwise_byte_diffs_ms", (perf_counter() - started) * 1000)
    with pytest.raises(CapabilityError, match="Select source and target"):
        reference_check_result(consensus=cm, **{**args, "target_row": 1})
    with pytest.raises(CapabilityError, match="entire 8-byte"):
        reference_check_result(consensus=cm, **{**args, "byte_offset": 128})
    first = reference_rows_result(consensus=cm, limit=1)
    second = reference_rows_result(consensus=cm, after=first["next_after"], limit=1)
    assert first["build_id"] == second["build_id"]
    assert first["rows"] + second["rows"] == page["rows"][:2]


def test_cli_rest_mcp_parity(family, monkeypatch, capsys):
    pytest.importorskip("mcp")
    cli_main = importlib.import_module("memdiver.cli.main")

    monkeypatch.setattr(cli_main, "_setup_logging", lambda verbose: None)
    from memdiver.mcp_server.server import create_server

    paths, sources, targets = family
    options = {"dump_paths": list(paths), **OPTIONS}
    tools = {t.name: t.fn for t in create_server()._tool_manager.list_tools()}
    rest = TestClient(create_app())
    prefix = "/api/analysis/consensus"
    built = rest.post(prefix, json=options)
    assert built.status_code == 200, built.text
    cached = {"consensus_id": built.json()["consensus_id"]}

    def cli(action, args=()):
        monkeypatch.setattr(sys, "argv", [
            "memdiver", "consensus-reference", action, *paths, "--propagate",
            "--align-by", "module_relative", "--allocator", "off", *args,
        ])
        with pytest.raises(SystemExit) as exc:
            cli_main.main()
        assert exc.value.code == 0
        return json.loads(capsys.readouterr().out)

    rows = cli("rows")
    assert rows == json.loads(tools["consensus_reference_rows"](**options))
    assert rows == rest.post(prefix + "/reference/rows", json=cached).json()
    assert rows == rest.post(prefix + "/reference/rows", json=options).json()
    selection = _selection(rows, sources[0], targets[0])
    flags = [piece for key, val in selection.items()
             for piece in ("--" + key.replace("_", "-"), str(val))]
    checked = cli("check", flags)
    assert checked == json.loads(tools["consensus_reference_check"](**options, **selection))
    assert checked == rest.post(prefix + "/reference/check", json={**cached, **selection}).json()
    stale = rest.post(prefix + "/reference/check", json={
        **options, "dump_paths": list(reversed(paths)), **selection,
    })
    assert stale.status_code == 409
    assert stale.json()["code"] == "consensus.reference_stale_build"


def test_hole_and_truncated_reads_leave_agreement_unresolved(tmp_path):
    path = tmp_path / "partial.msl"
    writer = MslWriter(path, arch_type=ArchType.X86_64, os_type=OSType.LINUX)
    writer.add_memory_region(0x1000, bytes(PAGE), page_states=[PageState.CAPTURED, PageState.FAILED])
    writer.add_memory_region(0x4000, bytes(PAGE - 8) + struct.pack("<Q", 0x8005))
    writer.write()
    raw = tmp_path / "truncated.dump"
    raw.write_bytes(bytes(4))
    source = ReferenceRow(0, 16, "source", "in_use", (0x1FFC, 0x4FF8, 0), (16,) * 3)
    target = ReferenceRow(16, 16, "target", "in_use", (0x8000,) * 3, (16,) * 3)
    with open_dump(path) as sparse, open_dump(raw) as truncated:
        memory = VaMemory(sparse)
        assert compare_reference(source, 0, target, [memory, memory, VaMemory(truncated)]) == [
            ("unobserved", None), ("expected_target_offset_unavailable", 5), ("unobserved", None),
        ]


def test_reference_tools_are_discoverable_and_guarded(family, monkeypatch, request):
    pytest.importorskip("mcp")
    from memdiver.api.config import get_settings
    from memdiver.api.services.agent_chat import tool_access_map
    from memdiver.app.agent_chat.contracts import TOOL_PREFIX
    from memdiver.app.agent_chat.gate import ApprovalGate
    from memdiver.app.agent_chat.tool_schemas import build_tools
    from memdiver.mcp_server.server import create_server

    paths, sources, targets = family
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(Path(paths[0]).parent))
    get_settings.cache_clear()
    request.addfinalizer(get_settings.cache_clear)
    server = create_server()
    tools = {t.name: t for t in server._tool_manager.list_tools()}
    access = tool_access_map()
    catalog = build_tools([(t.name, t.description, t.parameters) for t in tools.values()],
                          access, "full")

    async def emit(event):
        pytest.fail(f"Unexpected approval event: {event}")

    gate = ApprovalGate(access, emit)
    args = {"dump_paths": list(paths), **OPTIONS}
    rows, check = "consensus_reference_rows", "consensus_reference_check"
    for name in (rows, check):
        assert name in {entry["function"]["name"] for entry in catalog}
        assert access[name] == "read"
        assert asyncio.run(gate.decide(TOOL_PREFIX + name, args)).allow
        selection = {} if name == rows else dict(build_id="old", source_row=0,
                                                target_row=0, byte_offset=0)
        outside = {**args, "dump_paths": [paths[0], "/definitely/not/admitted.msl"]}
        denied = json.loads(tools[name].fn(**outside, **selection))
        assert denied["code"] == "path.outside_sandbox"
    listed = json.loads(tools[rows].fn(**args))
    result = json.loads(tools[check].fn(**args, **_selection(listed, sources[0], targets[0])))
    assert [member["status"] for member in result["members"]] == EXPECTED


def test_agent_chat_lists_rows_and_uses_returned_build_id(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    from memdiver.app.agent_chat.chat_model import ModelTurn, Usage
    from memdiver.app.agent_chat.compat_backend import CompatAgentBackend
    from tests.test_agent_chat_compat_backend import Harness, _drive, _spec, _turn

    captures = [_ptmalloc_capture(tmp_path / f"agent-{i}.msl", i) for i in range(2)]
    paths, sources, targets = zip(*captures)
    build_args = {"dump_paths": list(paths), **OPTIONS}
    rows, check = "consensus_reference_rows", "consensus_reference_check"

    class ReferenceModel:
        async def complete(self, messages, tools, on_text):
            offered = {entry["function"]["name"] for entry in tools}
            assert {rows, check} <= offered
            tool_results = [json.loads(message["content"]) for message in messages
                            if message["role"] == "tool"]
            if not tool_results:
                return _turn(("list-rows", rows, json.dumps(build_args)))
            if len(tool_results) == 1:
                selection = _selection(tool_results[0], sources[0], targets[0])
                return _turn(("check-reference", check, json.dumps({**build_args, **selection})))
            assert tool_results[1]["members"][1]["status"] == "same_target_and_offset"
            return ModelTurn("Both references agree.", (), "", Usage(1, 1, True), "stop")

        async def aclose(self):
            pass

    spec = _spec(tmp_path, {
        "MEMDIVER_ALLOWED_ROOTS": str(tmp_path), "XDG_DATA_HOME": str(tmp_path / "xdg"),
    }, tool_set="compact")
    backend = CompatAgentBackend(lambda _settings: ReferenceModel())
    harness = Harness()
    # The MCP SDK forwards stderr to the child and needs a real file descriptor.
    stdio = importlib.import_module("mcp.client.stdio")
    stdio_client = stdio.stdio_client
    with (tmp_path / "mcp-stderr.log").open("w") as errlog:
        monkeypatch.setattr(stdio, "stdio_client", lambda params: stdio_client(params, errlog=errlog))
        asyncio.run(_drive(backend, spec, harness))
    assert [(call["name"], call["access"]) for call in harness.of("tool_call")] == [
        (rows, "read"), (check, "read"),
    ]
    assert [result["ok"] for result in harness.of("tool_result")] == [True, True]
    assert harness.of("approval_request") == []
    assert harness.of("result")[0]["stop_reason"] == "success"


def test_cached_reference_selection_expires_when_capture_changes(tmp_path):
    captures = [_ptmalloc_capture(tmp_path / f"replace-{i}.msl", i) for i in range(2)]
    paths, sources, targets = zip(*captures)
    cm = build_consensus(paths, propagate=True, alignment="module_relative", allocator="off")
    page = reference_rows_result(consensus=cm)
    selection = _selection(page, sources[0], targets[0])
    with Path(paths[1]).open("ab") as capture:
        capture.write(b"changed")
    with pytest.raises(CapabilityError) as stale:
        reference_check_result(consensus=cm, **selection)
    assert stale.value.code == "consensus.reference_stale_build"


def test_pointer_uses_its_members_full_allocator_extent():
    class Field:
        def __init__(self, value):
            self.data = struct.pack("<Q", value)

        def read(self, va, length):
            return self.data

    source = ReferenceRow(0, 16, "source", "in_use", (0x3000, 0x4000), (16, 16))
    target = ReferenceRow(16, 16, "target", "in_use", (0x5000, 0x6000), (16, 32))
    assert compare_reference(source, 0, target, [Field(0x5005), Field(0x6018)]) == [
        ("same_target_and_offset", 5), ("different_offset", 24),
    ]
    assert compare_reference(source, 0, target, [Field(0x5005), Field(0x6020)])[-1] == (
        "points_elsewhere", None,
    )


def test_reference_rows_require_propagation(tmp_path):
    captures = [_ptmalloc_capture(tmp_path / f"ordinary-{i}.msl", i) for i in range(2)]
    paths, _, _ = zip(*captures)
    with pytest.raises(CapabilityError) as unsupported:
        reference_rows_result(dump_paths=paths, allocator="off")
    assert unsupported.value.code == "consensus.reference_unavailable"


# -- CONSFIX: slab-keyed VAs, build reuse, the empty reason, the preflight ------------


def _propagated(paths):
    return build_consensus(paths, propagate=True, alignment="module_relative", allocator="off")


def test_row_vas_are_keyed_on_slab_offset_not_position(tmp_path):
    captures = [_ptmalloc_capture(tmp_path / f"keyed-{i}.msl", i) for i in range(2)]
    cm = _propagated([c[0] for c in captures])
    before = eligible_rows(cm)
    assert len(before) >= 2
    # A layout row appended AFTER the object rows used to shift every VA by one row.
    cm.msl_layout.append((cm.size, 16, [0xDEAD0000, 0xBEEF0000]))
    cm._slab_starts_cache = None
    assert eligible_rows(cm) == before
    # So did an object row that is no longer listed.
    *kept, dropped = cm.object_rows
    cm.object_rows = kept
    assert eligible_rows(cm) == {k: v for k, v in before.items() if k != dropped.slab_offset}


def test_dump_paths_surfaces_reuse_one_build_per_selection(tmp_path, monkeypatch):
    import memdiver.app.tools_consensus_reference as tools

    captures = [_ptmalloc_capture(tmp_path / f"reuse-{i}.msl", i) for i in range(2)]
    paths, sources, targets = zip(*captures)
    builds = []
    real_build = tools.build_consensus
    monkeypatch.setattr(tools, "build_consensus",
                        lambda *a, **k: builds.append(1) or real_build(*a, **k))
    monkeypatch.setattr(tools, "_index_cache", type(tools._index_cache)())
    options = {"dump_paths": list(paths), **OPTIONS}
    full = reference_rows_result(**options)
    first = reference_rows_result(**options, limit=1)
    rest = reference_rows_result(**options, after=first["next_after"], limit=500)
    reference_check_result(**options, **_selection(full, sources[0], targets[0]))
    assert len(builds) == 1
    assert first["rows"] + rest["rows"] == full["rows"]
    assert rest["next_after"] is None and full["total"] == len(full["rows"])
    # A rewritten capture is a different selection, not a stale hit.
    with Path(paths[1]).open("ab") as capture:
        capture.write(b"changed")
    reference_rows_result(**options)
    assert len(builds) == 2


def test_build_id_is_derived_once_and_kept_on_the_build(tmp_path, monkeypatch):
    import memdiver.app.tools_consensus_reference as tools

    captures = [_ptmalloc_capture(tmp_path / f"memo-{i}.msl", i) for i in range(2)]
    cm = _propagated([c[0] for c in captures])
    derived = []
    real = tools._build_id
    monkeypatch.setattr(tools, "_build_id", lambda *a: derived.append(1) or real(*a))
    page = reference_rows_result(consensus=cm)
    reference_rows_result(consensus=cm, after=page["rows"][0]["slab_offset"])
    assert len(derived) == 1 and cm.reference_index.build_id == page["build_id"]


def _window_bounded(cm):
    from dataclasses import replace
    cm.object_rows = [replace(row, extent_source="window") for row in cm.object_rows]
    return cm


def test_window_bounded_build_names_why_it_lists_no_rows(tmp_path, monkeypatch, capsys):
    pytest.importorskip("mcp")
    import memdiver.app.tools_consensus_reference as tools
    from memdiver.api.services.consensus_session import get_consensus_manager
    from memdiver.mcp_server.server import create_server

    captures = [_ptmalloc_capture(tmp_path / f"window-{i}.msl", i) for i in range(2)]
    paths = [c[0] for c in captures]
    cm = _window_bounded(_propagated(paths))
    page = reference_rows_result(consensus=cm)
    assert page["total"] == 0 and page["rows"] == []
    assert page["reason"]["code"] == "consensus.reference_no_heap_bounded_rows"
    assert "Windows minidump" in page["reason"]["message"]
    assert page["reason"]["details"]["window_rows"] == len(cm.object_rows)

    app = create_app()
    consensus_id = get_consensus_manager().register(cm).session_id
    rest = TestClient(app).post("/api/analysis/consensus/reference/rows",
                                json={"consensus_id": consensus_id})
    assert rest.status_code == 200, rest.text
    assert rest.json() == page

    real_build = tools.build_consensus
    monkeypatch.setattr(tools, "build_consensus",
                        lambda *a, **k: _window_bounded(real_build(*a, **k)))
    monkeypatch.setattr(tools, "_index_cache", type(tools._index_cache)())
    mcp_tools = {t.name: t.fn for t in create_server()._tool_manager.list_tools()}
    assert json.loads(mcp_tools["consensus_reference_rows"](dump_paths=paths, **OPTIONS)) == page

    cli_main = importlib.import_module("memdiver.cli.main")
    monkeypatch.setattr(cli_main, "_setup_logging", lambda verbose: None)
    monkeypatch.setattr(sys, "argv", ["memdiver", "consensus-reference", "rows", *paths,
                                      "--propagate", "--align-by", "module_relative",
                                      "--allocator", "off"])
    with pytest.raises(SystemExit) as exc:
        cli_main.main()
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out) == page


def test_heap_bounded_builds_carry_no_reason(family):
    paths, _, _ = family
    assert reference_rows_result(consensus=_propagated(paths))["reason"] is None


def _native_msl(path):
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64, imported=False)
    writer.add_memory_region(0x10000, bytes(PAGE))
    writer.write()
    return str(path)


def _minidump_msl_without_modules(path):
    writer = MslWriter(path, os_type=OSType.WINDOWS, arch_type=ArchType.X86_64, imported=True)
    writer.add_import_provenance(source_format=SourceFormat.MINIDUMP, tool_name="memdiver",
                                 note="", orig_file_size=0)
    writer.add_memory_region(0x10000, bytes(PAGE))
    writer.write()
    return str(path)


def test_propagation_preflight_matches_the_build(tmp_path, family):
    client = TestClient(create_app())
    url = "/api/analysis/consensus/propagation-support"
    paths, _, _ = family
    supported = client.post(url, json={"dump_paths": list(paths)})
    assert supported.status_code == 200, supported.text
    assert supported.json() == {"available": True, "code": None, "message": None}

    raw = [tmp_path / f"flat-{i}.bin" for i in range(2)]
    for i, path in enumerate(raw):
        path.write_bytes(bytes([i]) * PAGE)
    native = [_native_msl(tmp_path / f"native-{i}.msl") for i in range(2)]
    minidump = [_minidump_msl_without_modules(tmp_path / f"mdmp-{i}.msl") for i in range(2)]
    for selection, why in [([str(p) for p in raw], "no process image view"),
                           (native, "native .msl"),
                           (minidump, "minidump .msl without a module list")]:
        answer = client.post(url, json={"dump_paths": selection}).json()
        assert answer["available"] is False
        assert answer["code"] == "consensus.propagation_unavailable"
        assert "minidump-imported .msl with a module list" in answer["message"]
        assert why in answer["message"]
        with pytest.raises(CapabilityError) as refused:
            build_consensus(selection, propagate=True)
        assert refused.value.message == answer["message"]
        # ...and without propagation the same selection still builds.
        assert build_consensus(selection).num_dumps == 2
    assert client.post(url, json={"dump_paths": [paths[0]]}).status_code == 400
