import duckdb

from memdiver.analysis.record import AnalysisEntry
from memdiver.core.image.ram_map_annotations import matching_annotations
from memdiver.core.location import AddressSpace, Location


def test_matches_physical_range_and_projected_process_alias():
    capture = "fixture"
    physical = AnalysisEntry(capture, "annotation", "human", label="boundary", length=6,
                             locations=(Location(AddressSpace.PHYSICAL, 0x5001),))
    virtual = AnalysisEntry(capture, "annotation", "human", label="alias", length=12,
                            locations=(Location(AddressSpace.PROCESS_VA, 0x2000, pid=43),))
    unrelated = AnalysisEntry(capture, "annotation", "human",
                              locations=(Location(AddressSpace.PHYSICAL, 0x5001,
                                                  capture_id="other"),))
    with duckdb.connect() as db:
        db.execute("CREATE TABLE mappings AS SELECT 42 pid, 8192 AS va, 5 AS pfn")
        db.execute("CREATE TABLE aliases AS SELECT 42 AS owner, 43 AS pid")
        db.execute("CREATE TABLE captured_bytes AS SELECT 20481 lo, 24576 hi")
        entries = [physical, virtual, unrelated]
        page = matching_annotations(entries, capture, 0x5004, 0x5008, db, limit=1)
        assert page == {"entries": [{
            "id": virtual.id, "kind": "annotation", "label": "alias", "physical": "0x5004",
            "length": 4, "pid": 43, "virtual": "0x2004",
        }], "more": True}
        second = matching_annotations(entries, capture, 0x5004, 0x5008, db, offset=1)
        assert second["entries"][0]["id"] == physical.id
        assert second["entries"][0]["length"] == 3
        assert second["more"] is False


def test_process_annotation_preserves_high_address_bits():
    capture = "fixture"
    virtual_start = 0xFFFF000000001003
    virtual = AnalysisEntry(capture, "annotation", "human", length=5, locations=(
        Location(AddressSpace.PROCESS_VA, virtual_start, pid=7),
    ))
    with duckdb.connect() as db:
        db.execute("CREATE TABLE mappings(pid INTEGER, va UBIGINT, pfn UBIGINT)")
        db.execute("INSERT INTO mappings VALUES (?, ?, ?)", [7, virtual_start - 3, 7])
        db.execute("CREATE TABLE aliases AS SELECT 7 AS owner, 7 AS pid")
        db.execute("CREATE TABLE captured_bytes AS SELECT 28672 lo, 32768 hi")
        page = matching_annotations([virtual], capture, 0x7004, 0x7008, db)
        assert page["entries"][0]["virtual"] == hex(virtual_start + 1)
        assert page["entries"][0]["length"] == 4
