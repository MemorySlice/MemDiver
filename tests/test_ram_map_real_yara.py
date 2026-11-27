"""Opt-in real-image RAM Map finding and hex round trip."""
import os
from dataclasses import replace
from pathlib import Path

import pytest

from memdiver.analysis.case import Case
from memdiver.api.routers.image import (
    RamMapHexRequest, ram_map_finding, ram_map_hex_target, ram_map_page,
)
from memdiver.app.tools_yara import yara_scan_dump_result
from memdiver.core.dump_source import open_dump
from memdiver.core.image import ram_map
from memdiver.core.image.view_descriptor import ViewDescriptor

SOURCE = os.environ.get("MEMDIVER_RAM_MAP_TEST_VIEW")


@pytest.mark.skipif(not SOURCE, reason="set MEMDIVER_RAM_MAP_TEST_VIEW to a profiled full-image descriptor")
def test_real_yara_match_spans_two_nonadjacent_frames(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    source = Path(SOURCE).expanduser()
    descriptor = ViewDescriptor.read(source)
    case = Case.init("ram-map-test")
    descriptor = replace(descriptor, image=str(descriptor.image_path(source)),
                         profile=replace(descriptor.profile, isf=str(descriptor.isf_path(source))))
    view = str(descriptor.write(case.dir / "views" / "test.mdview"))
    ram_map.build(view, case.dir, lambda *_: None, lambda: False)
    with ram_map.open_index(view, case.dir) as db:
        mappings = db.execute("""
            SELECT a.pid, a.va + 4080, a.pfn, b.pfn
            FROM mappings a JOIN mappings b ON a.pid = b.pid AND a.va + 4096 = b.va
            JOIN frames fa ON fa.pid = a.pid AND fa.pfn = a.pfn
            JOIN frames fb ON fb.pid = b.pid AND fb.pfn = b.pfn
            WHERE a.pfn + 1 <> b.pfn AND a.pfn <> b.pfn AND a.kind = b.kind
            ORDER BY a.pid, a.va LIMIT 1
        """).fetchone()
    assert mappings is not None, "fixture needs adjacent VAs in nonadjacent captured frames"
    pid, va, head, tail = mappings
    process = ram_map_hex_target(RamMapHexRequest(view_path=view, pid=pid, address=hex(va), length=32))
    assert process["length"] == 32
    with open_dump(process["view_path"]) as process_view:
        sample = process_view.read_range(process["offset"], 32, process["view"])
    assert len(sample) == 32
    rule = "rule exact_span { strings: $m = { " + sample.hex(" ") + " } condition: $m }"
    result = yara_scan_dump_result(process["view_path"], rule_source=rule,
                                   view="va", offset=va, length=32).payload
    assert result["row_count"] == 1
    hit = result["rows"][0]
    assert (hit["va"], hit["length"]) == (va, 32)
    location = ram_map_finding(view, process["view_path"], hex(hit["va"]), hit["length"])
    assert location["covered_bytes"] == 32
    assert [int(part["physical"], 16) for part in location["fragments"]] == [head * 4096 + 4080, tail * 4096]

    expected = 0
    for fragment in location["fragments"]:
        physical = int(fragment["physical"], 16)
        target = ram_map_hex_target(RamMapHexRequest(
            view_path=view, address=fragment["physical"], length=fragment["length"]))
        with open_dump(target["view_path"]) as physical_view:
            content = physical_view.read_range(target["offset"], target["length"], target["view"])
        assert bool(content == sample[expected:expected + fragment["length"]])
        expected += fragment["length"]
        lookup = ram_map_finding(view, target["view_path"], fragment["physical"], fragment["length"])
        assert lookup["covered_bytes"] == fragment["length"]

        alias_offset = 0
        aliases = []
        while True:
            page = ram_map_page(view, physical // 4096, alias_offset)
            aliases.extend((alias_pid, alias_va) for alias_pid, alias_va, *_ in page["mappings"])
            if not page["more"]:
                break
            alias_offset += 100
        assert (pid, hex(int(fragment["virtual"], 16) // 4096 * 4096)) in aliases
        with ram_map.open_index(view, case.dir) as db:
            expected_aliases = db.execute("""
                SELECT DISTINCT aliases.pid, mappings.va FROM mappings JOIN aliases ON aliases.owner = mappings.pid
                WHERE pfn = ?
            """, [physical // 4096]).fetchall()
        assert set(aliases) == {(p, hex(v)) for p, v in expected_aliases}
