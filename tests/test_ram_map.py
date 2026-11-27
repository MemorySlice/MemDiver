"""RAM map counts and exact address projection across sparse captures."""
import duckdb

from memdiver.core.image.ram_map import _flush, inspect, materialize_overview, physical_fragments, project, viewport


def test_sparse_capture_and_shared_aliases():
    with duckdb.connect() as db:
        db.execute("CREATE TABLE captured AS SELECT 0 AS lo, 2 AS hi UNION ALL SELECT 4, 5")
        db.execute("CREATE TABLE captured_bytes AS SELECT lo * 4096 AS lo, hi * 4096 AS hi FROM captured")
        db.execute("CREATE TABLE spaces AS SELECT 1 AS pid, 'first' AS name, 'observed' AS state "
                   "UNION ALL SELECT 2, 'second', 'partial'")
        db.execute("CREATE TABLE aliases AS SELECT 1 AS owner, 1 AS pid UNION ALL SELECT 1, 3 "
                   "UNION ALL SELECT 2, 2")
        db.execute("CREATE TABLE walk_notes AS SELECT 2 AS pid, 'incomplete_page_table_walk' AS reason")
        db.execute("CREATE TABLE mappings(pid INTEGER, va UBIGINT, pfn UBIGINT, kind VARCHAR, "
                   "permissions VARCHAR, leaf BIGINT)")
        _flush(db, [(1, 0x1000, 0, "anon", "rw-", 4096), (1, 0x2000, 4, "anon", "rw-", 4096),
                    (1, 0x3000, 3, "anon", "rw-", 4096), (1, 0x4000, 0, "anon", "rw-", 4096),
                    (2, 0x1000, 0, "anon", "rw-", 4096)])
        db.execute("CREATE TABLE frames AS SELECT DISTINCT pid, pfn FROM mappings "
                   "WHERE EXISTS (SELECT 1 FROM captured WHERE pfn >= lo AND pfn < hi)")
        db.execute("CREATE TABLE totals AS SELECT 1 AS pid, 2 AS resident_frames, "
                   "1 AS single_mapper_frames, 1.5 AS proportional_frames")
        tile = viewport(db, 0, 2, 3, 0, "")
        assert tile["walk_notes"] == [(2, "incomplete_page_table_walk")]
        assert tile["captured"] == [2, 0, 1]
        assert set(map(tuple, tile["union"])) == {(0, 1), (2, 1)}
        assert set(map(tuple, tile["counts"])) == {(1, 0, 1), (1, 2, 1), (2, 0, 1)}
        assert viewport(db, 0, 2, 3, 0, "", "single")["counts"] == [(1, 2, 1)]
        assert set(viewport(db, 0, 2, 3, 0, "", "multiple")["counts"]) == {(1, 0, 1), (2, 0, 1)}
        materialize_overview(db, 2)
        assert set(viewport(db, 0, 2, 64, 0, "", "multiple")["counts"]) == {(1, 0, 1), (2, 0, 1)}
        assert viewport(db, 0, 2, 64, 0, "", "single")["counts"] == [(1, 2, 1)]
        assert len(inspect(db, 0)["mappings"]) == 5
        match = project(db, 3, 0x1FFE, 0x1004)
        assert match["fragments"] == [
            {"virtual": "0x1ffe", "physical": "0xffe", "length": 2},
            {"virtual": "0x2000", "physical": "0x4000", "length": 4096},
        ]
        assert match["covered_bytes"] == 4098
        assert match["requested_bytes"] == 4100
        from memdiver.core.image.ram_map import finding_attribution

        assert [part["mapped"] for part in finding_attribution(db, [match], 2)[0]["fragments"]] == [True, False]
        assert [part["mapped"] for part in finding_attribution(db, [match], 3)[0]["fragments"]] == [True, True]
        assert physical_fragments(db, 0x1FFE, 0x2004) == {
            "fragments": [{"physical": "0x1ffe", "length": 2},
                          {"physical": "0x4000", "length": 2}],
            "covered_bytes": 4,
            "requested_bytes": 0x2004,
        }
        db.execute("INSERT INTO captured_bytes VALUES (12289, 12290)")
        partial = project(db, 1, 0x3000, 3)
        assert partial["fragments"] == [{"virtual": "0x3001", "physical": "0x3001", "length": 1}]
        assert partial["covered_bytes"] == 1
        assert partial["requested_bytes"] == 3


def test_build_publishes_once_and_cancellation_leaves_no_index(tmp_path, monkeypatch):
    import pytest

    from memdiver.core.image import ram_map
    from memdiver.core.service_errors import CapabilityError

    target = tmp_path / "case" / "map.duckdb"
    monkeypatch.setattr(ram_map, "index_path", lambda *_: ("view", "descriptor", target))
    builds = []

    def produce(path, descriptor, destination, progress, cancel):
        builds.append((path, descriptor))
        destination.touch()

    monkeypatch.setattr(ram_map, "_build_index", produce)
    with pytest.raises(CapabilityError, match="cancelled"):
        ram_map.build("view", tmp_path, lambda *_: None, lambda: True)
    assert not target.exists()
    for _ in range(2):
        assert ram_map.build("view", tmp_path, lambda *_: None, lambda: False) == {"ready": True}
    assert builds == [("view", "descriptor")]


def test_concurrent_workers_share_the_published_index(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from memdiver.core.image import ram_map

    target = tmp_path / "case" / "map.duckdb"
    monkeypatch.setattr(ram_map, "index_path", lambda *_: ("view", "descriptor", target))
    active, waiting, release = Event(), Event(), Event()
    builds = []

    def produce(path, descriptor, destination, progress, cancel):
        builds.append((path, descriptor))
        active.set()
        assert release.wait(timeout=5)
        destination.touch()

    monkeypatch.setattr(ram_map, "_build_index", produce)
    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(ram_map.build, "view", tmp_path, lambda *_: None, lambda: False)
        assert active.wait(timeout=5)
        second = workers.submit(ram_map.build, "view", tmp_path, lambda *_: waiting.set(), lambda: False)
        try:
            assert waiting.wait(timeout=5)
            assert not target.exists()
        finally:
            release.set()
        assert first.result(timeout=5) == second.result(timeout=5) == {"ready": True}
    assert builds == [("view", "descriptor")]


def test_index_identity_tracks_profile_and_rejects_replaced_image(tmp_path, monkeypatch):
    import hashlib
    import pytest

    from memdiver.core.image.ram_map import index_path
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
    from memdiver.core.service_errors import CapabilityError

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    image = tmp_path / "image.raw"
    image.write_bytes(b"fixture image")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    keys = []
    for number in (1, 2):
        profile = tmp_path / f"symbols-{number}.json"
        profile.write_text(str(number))
        profile_digest = hashlib.sha256(profile.read_bytes()).hexdigest()
        view = ViewDescriptor(str(image), digest, ViewKind.KERNEL,
                              profile=ProfileRef(str(profile), profile_digest))
        path = view.write(tmp_path / f"image-{number}.mdview")
        keys.append(index_path(str(path), tmp_path)[2])
    assert keys[0] != keys[1]
    image.write_bytes(b"replacement fixture image")
    with pytest.raises(CapabilityError, match="image changed"):
        index_path(str(path), tmp_path)
