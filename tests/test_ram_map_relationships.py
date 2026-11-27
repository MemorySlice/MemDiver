import duckdb

from memdiver.core.image.ram_map_relationships import overlap


def test_overlap_uses_frame_identity_and_reports_each_alias():
    with duckdb.connect() as db:
        db.execute("""
            CREATE TABLE frames AS FROM (VALUES (1, 1), (1, 5), (2, 5), (2, 8), (3, 7), (3, 9)) f(pid, pfn);
            CREATE TABLE totals AS SELECT pid, count(*) AS resident_frames FROM frames GROUP BY pid;
            CREATE TABLE aliases AS FROM (VALUES (1, 1), (2, 2), (3, 3), (1, 4)) a(owner, pid);
            CREATE TABLE spaces AS FROM (VALUES (1, 'one', 'observed'), (2, 'two', 'partial'),
                                                (3, 'three', 'observed')) s(pid, name, state);
            CREATE TABLE mappings AS
            SELECT *, '/lib/shared' AS kind, 'r--' AS permissions FROM frames
            UNION ALL SELECT 1, 5, '[anon]', 'rw-'
            UNION ALL SELECT 1, 5, '/lib/shared', 'r--'
        """)
        result = overlap(db, 1, 2)
        assert result["shared_frames"] == 1
        assert result["left"]["frames"] == result["right"]["frames"] == 2
        assert result["right"]["state"] == "partial"
        assert result["groups"] == [{
            "left": [{"label": "/lib/shared", "permissions": "r--"}, {"label": "[anon]", "permissions": "rw-"}],
            "right": [{"label": "/lib/shared", "permissions": "r--"}],
            "frames": 1, "example_pfn": 5,
        }]
        assert overlap(db, 1, 3)["shared_frames"] == 0
        aliases = overlap(db, 1, 4)
        assert aliases["same_address_space"] and aliases["shared_frames"] == 2

        db.execute("""
            INSERT INTO frames VALUES (1, 10), (2, 10), (1, 11), (2, 11);
            INSERT INTO mappings VALUES
                (1, 10, '[anon]', 'rw-'), (2, 10, '[anon]', 'rw-'),
                (1, 11, '[anon]', 'rw-'), (2, 11, '[anon]', 'rw-');
            UPDATE totals SET resident_frames = 4 WHERE pid IN (1, 2)
        """)
        ranked = overlap(db, 1, 2)
        assert ranked["shared_frames"] == 3
        assert [group["example_pfn"] for group in ranked["groups"]] == [5, 10]
