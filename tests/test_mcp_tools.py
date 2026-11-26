"""Call the MCP tool functions without starting an MCP server."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from memdiver.core.service_errors import FileNotFoundServiceError
from memdiver.mcp_server.session import ToolSession
from memdiver.mcp_server import tools
from memdiver.mcp_server import tools_inspect
from memdiver.mcp_server import tools_xref

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "dataset"


@pytest.fixture(scope="module", autouse=True)
def ensure_fixtures():
    """Generate fixtures if not already present."""
    from tests.fixtures.generate_fixtures import generate_dataset
    generate_dataset()


@pytest.fixture
def session():
    return ToolSession()


# --- ToolSession ---

class TestToolSession:
    def test_set_dataset_valid(self, session):
        result = session.set_dataset(str(FIXTURE_ROOT))
        assert result["status"] == "ok"
        assert session.dataset_root == FIXTURE_ROOT.resolve()

    def test_set_dataset_invalid(self, session):
        # Migrated (Phase 1, G2): set_dataset now RAISES a CapabilityError for a
        # missing root instead of returning a presentation ``{"error": ...}`` dict.
        with pytest.raises(FileNotFoundServiceError):
            session.set_dataset("/nonexistent/path")

    def test_require_dataset_raises(self, session):
        with pytest.raises(ValueError, match="No dataset root"):
            session.require_dataset()

    def test_require_dataset_after_set(self, session):
        session.set_dataset(str(FIXTURE_ROOT))
        assert session.require_dataset() == FIXTURE_ROOT.resolve()

    def test_clear(self, session):
        session.set_dataset(str(FIXTURE_ROOT))
        session.clear()
        assert session.dataset_root is None
        assert session.scan_cache is None


# --- scan_dataset ---

class TestScanDataset:
    def test_scan_returns_protocols(self, session):
        result = tools.scan_dataset(session, str(FIXTURE_ROOT))
        assert "protocol_versions" in result
        assert "total_runs" in result
        assert result["total_runs"] > 0

    def test_scan_caches(self, session):
        r1 = tools.scan_dataset(session, str(FIXTURE_ROOT))
        r2 = session.get_or_scan()
        assert r1 == r2

    def test_scan_invalid_root_raises_capability_error(self, session):
        """A bad root must raise set_dataset's structured CapabilityError
        (Phase 1, G2) — the surface funnels it — rather than raising an
        unstructured ValueError via get_or_scan or returning an error dict. The
        raise happens before any state is mutated, so dataset_root stays None."""
        with pytest.raises(FileNotFoundServiceError):
            tools.scan_dataset(session, "/nonexistent/dataset/root")
        assert session.dataset_root is None


# --- list_phases ---

class TestListPhases:
    def test_list_phases_openssl(self, session):
        lib_dir = FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl"
        result = tools.list_phases(session, str(lib_dir))
        assert "phases" in result
        assert len(result["phases"]) > 0
        assert result["runs"] > 0

    def test_list_phases_invalid_dir(self, session):
        # Migrated (Phase 1, G2): raises instead of returning an error dict.
        with pytest.raises(FileNotFoundServiceError):
            tools.list_phases(session, "/nonexistent")


# --- list_protocols ---

class TestListProtocols:
    def test_returns_tls_and_ssh(self, session):
        result = tools.list_protocols(session)
        names = [p["name"] for p in result["protocols"]]
        assert "TLS" in names
        assert "SSH" in names

    def test_protocol_has_versions(self, session):
        result = tools.list_protocols(session)
        tls = next(p for p in result["protocols"] if p["name"] == "TLS")
        assert "12" in tls["versions"]
        assert "13" in tls["versions"]


# --- set_region_filter / get_region_filter ---

class TestRegionFilter:
    def test_default_is_unfiltered(self, session):
        assert tools.get_region_filter(session) == {
            "region_filter": None, "active": False}

    def test_set_normalises_to_note(self, session):
        from memdiver.core.region_view_filter import region_filter_note
        result = tools.set_region_filter(session, "stack, heap")
        assert result["active"] is True
        assert result["region_filter"] == region_filter_note("heap,stack")
        assert result["region_filter"].startswith("regions=")
        assert session.region_filter == result["region_filter"]
        assert tools.get_region_filter(session) == result

    def test_note_round_trips(self, session):
        note = tools.set_region_filter(session, "heap")["region_filter"]
        assert tools.set_region_filter(session, note)["region_filter"] == note

    @pytest.mark.parametrize("clear", [None, "all", ""])
    def test_all_none_and_blank_clear(self, session, clear):
        tools.set_region_filter(session, "heap")
        result = tools.set_region_filter(session, clear)
        assert result == {"region_filter": None, "active": False}
        assert session.region_filter is None

    def test_unknown_category_is_invalid_input_and_keeps_filter(self, session):
        from memdiver.core.service_errors import CapabilityError, ErrorCategory
        before = tools.set_region_filter(session, "heap")["region_filter"]
        with pytest.raises(CapabilityError) as exc:
            tools.set_region_filter(session, "heap,bogus")
        assert exc.value.category is ErrorCategory.INVALID_INPUT
        assert session.region_filter == before

    def test_session_clear_resets_filter(self, session):
        tools.set_region_filter(session, "heap")
        session.clear()
        assert tools.get_region_filter(session)["active"] is False


# --- analyze_library ---

class TestAnalyzeLibrary:
    def test_analyze_tls12(self, session):
        lib_dir = str(FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl")
        result = tools.analyze_library(
            session, [lib_dir], phase="pre_handshake",
            protocol_version="12",
        )
        assert "libraries" in result
        assert len(result["libraries"]) > 0

    def test_analyze_invalid_dir(self, session):
        # Migrated (Phase 1, G2): raises instead of returning an error dict.
        with pytest.raises(FileNotFoundServiceError):
            tools.analyze_library(
                session, ["/nonexistent"], phase="pre_handshake",
                protocol_version="12",
            )


# --- read_hex ---

class TestReadHex:
    def test_read_hex_basic(self, session):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = tools_inspect.read_hex(session, str(dump), offset=0, length=64)
        assert "hex_lines" in result
        assert len(result["hex_lines"]) == 4  # 64 bytes / 16 per line
        assert result["offset"] == 0
        assert result["length"] == 64

    def test_read_hex_clamped(self, session):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = tools_inspect.read_hex(session, str(dump), offset=0, length=999999)
        assert result["length"] <= tools_inspect.MAX_HEX_LENGTH

    def test_read_hex_missing_file(self, session):
        result = tools_inspect.read_hex(session, "/nonexistent.dump")
        assert "error" in result


# --- get_entropy ---

class TestGetEntropy:
    def test_entropy_profile(self, session):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = tools_inspect.get_entropy(session, str(dump))
        assert "overall_entropy" in result
        assert "stats" in result
        assert "profile_sample" in result
        assert isinstance(result["overall_entropy"], float)

    def test_entropy_missing_file(self, session):
        result = tools_inspect.get_entropy(session, "/nonexistent.dump")
        assert "error" in result

    def test_entropy_sample_spans_full_profile(self, session, tmp_path):
        """Downsampled profile_sample must span the whole profile (incl. the
        last entry), not just the first MAX_ENTROPY_SAMPLES window."""
        dump = tmp_path / "big.dump"
        dump.write_bytes(bytes(range(256)) * 16)  # 4096 bytes
        result = tools_inspect.get_entropy(session, str(dump), window=8, step=4)
        sample = result["profile_sample"]
        full = tools_inspect.compute_entropy_profile(
            dump.read_bytes(), window=8, step=4
        )
        # Truncation must have triggered for this to be a meaningful check.
        assert len(full) > tools_inspect.MAX_ENTROPY_SAMPLES
        assert len(sample) == tools_inspect.MAX_ENTROPY_SAMPLES
        assert sample[0]["offset"] == full[0][0]
        assert sample[-1]["offset"] == full[-1][0]


# --- extract_strings ---

class TestExtractStrings:
    def test_extract_strings_basic(self, session):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = tools_inspect._extract_strings(session, str(dump))
        assert "strings" in result
        assert "total_count" in result
        assert "truncated" in result

    def test_extract_strings_missing_file(self, session):
        result = tools_inspect._extract_strings(session, "/nonexistent.dump")
        assert "error" in result


# --- search_bytes ---

class TestSearchBytes:
    def test_finds_all_offsets(self, session, tmp_path):
        dump = tmp_path / "pattern.dump"
        # "ABAB" at offsets 0 and 8; padded with zeros in between.
        dump.write_bytes(b"ABAB" + b"\x00\x00\x00\x00" + b"ABAB")
        result = tools_inspect.search_bytes(session, str(dump), "41424142")
        assert result["pattern_hex"] == "41424142"
        assert result["pattern_len"] == 4
        assert result["offsets"] == [0, 8]
        assert result["count"] == 2
        assert result["truncated"] is False
        assert result["next_cursor"] == 0
        assert result["file_size"] == 12

    def test_accepts_0x_prefix_and_whitespace(self, session, tmp_path):
        dump = tmp_path / "prefix.dump"
        dump.write_bytes(b"\xde\xad\xbe\xef")
        result = tools_inspect.search_bytes(session, str(dump), " 0xdead beef ")
        assert result["pattern_hex"] == "deadbeef"
        assert result["offsets"] == [0]

    def test_empty_pattern_errors(self, session, tmp_path):
        dump = tmp_path / "empty.dump"
        dump.write_bytes(b"\x00\x01\x02")
        result = tools_inspect.search_bytes(session, str(dump), "")
        assert "error" in result

    def test_odd_length_hex_errors(self, session, tmp_path):
        dump = tmp_path / "odd.dump"
        dump.write_bytes(b"\x00\x01\x02")
        result = tools_inspect.search_bytes(session, str(dump), "abc")
        assert "error" in result

    def test_non_hex_chars_error(self, session, tmp_path):
        dump = tmp_path / "nonhex.dump"
        dump.write_bytes(b"\x00\x01\x02")
        result = tools_inspect.search_bytes(session, str(dump), "zz")
        assert "error" in result

    def test_missing_file(self, session):
        result = tools_inspect.search_bytes(session, "/nonexistent.dump", "41")
        assert "error" in result

    def test_pagination(self, session, tmp_path):
        dump = tmp_path / "many.dump"
        # 5 occurrences of 0xAA at offsets 0,2,4,6,8.
        dump.write_bytes(b"\xaa\x00" * 5)
        first = tools_inspect.search_bytes(
            session, str(dump), "aa", max_results=2,
        )
        assert first["offsets"] == [0, 2]
        assert first["count"] == 5
        assert first["truncated"] is True
        assert first["next_cursor"] == 2

        second = tools_inspect.search_bytes(
            session, str(dump), "aa", max_results=2, cursor=first["next_cursor"],
        )
        assert second["offsets"] == [4, 6]
        assert second["truncated"] is True
        assert second["next_cursor"] == 4

        third = tools_inspect.search_bytes(
            session, str(dump), "aa", max_results=2, cursor=second["next_cursor"],
        )
        assert third["offsets"] == [8]
        assert third["truncated"] is False
        assert third["next_cursor"] == 0


# --- get_session_info ---

class TestGetSessionInfo:
    def test_msl_session(self, session):
        msl_path = FIXTURE_ROOT / "msl" / "test_capture.msl"
        if not msl_path.exists():
            pytest.skip("MSL fixture not available")
        result = tools_inspect.get_session_info(session, str(msl_path))
        assert "dump_uuid" in result
        assert "pid" in result
        assert "modules" in result

    def test_non_msl_file(self, session):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = tools_inspect.get_session_info(session, str(dump))
        assert "error" in result

    def test_missing_file(self, session):
        result = tools_inspect.get_session_info(session, "/nonexistent.msl")
        assert "error" in result


# --- get_processes / get_modules / get_handles (granular inspect) ---

@pytest.mark.parametrize("fn_name, key", [
    ("get_processes", "processes"),
    ("get_modules", "modules"),
    ("get_handles", "handles"),
])
class TestGranularInspect:
    def test_msl(self, session, fn_name, key):
        msl_path = FIXTURE_ROOT / "msl" / "test_capture.msl"
        if not msl_path.exists():
            pytest.skip("MSL fixture not available")
        result = getattr(tools_inspect, fn_name)(session, str(msl_path))
        assert "error" not in result
        assert isinstance(result[key], list)

    def test_non_msl_file(self, session, fn_name, key):
        dump = next((FIXTURE_ROOT / "TLS12" / "scenario_a" / "openssl" / "openssl_run_12_1").glob("*.dump"))
        result = getattr(tools_inspect, fn_name)(session, str(dump))
        assert "error" in result

    def test_missing_file(self, session, fn_name, key):
        result = getattr(tools_inspect, fn_name)(session, "/nonexistent.msl")
        assert "error" in result


# --- _format_hex_lines ---

class TestFormatHexLines:
    def test_single_line(self):
        data = bytes(range(16))
        lines = tools_inspect._format_hex_lines(data, 0)
        assert len(lines) == 1
        assert lines[0].startswith("00000000")

    def test_offset(self):
        data = bytes(range(16))
        lines = tools_inspect._format_hex_lines(data, 0x100)
        assert lines[0].startswith("00000100")

    def test_partial_line(self):
        data = bytes(range(8))
        lines = tools_inspect._format_hex_lines(data, 0)
        assert len(lines) == 1


# --- tools_xref ---

class TestIdentifyStructure:
    def test_identify_structure_match(self, session, tmp_path):
        """identify_structure finds a structure in nonzero data."""
        dump = tmp_path / "test.dump"
        dump.write_bytes(b"\xff" * 128)
        result = tools_xref.identify_structure(session, str(dump), offset=0)
        if result.get("match"):
            assert "name" in result["match"]
            assert "confidence" in result["match"]
        else:
            assert result.get("reason")

    def test_identify_structure_missing_file(self, session):
        result = tools_xref.identify_structure(session, "/nonexistent.dump")
        assert "error" in result


class TestImportRawDump:
    def test_import_raw_dump(self, session, tmp_path):
        dump = tmp_path / "test.dump"
        dump.write_bytes(b"\xaa" * 256)
        out = tmp_path / "test.msl"
        result = tools.import_raw_dump(session, str(dump), str(out))
        assert "error" not in result
        assert result["total_bytes"] == 256
        assert out.is_file()

    def test_import_raw_dump_with_region_types(self, session, tmp_path):
        from tests.fixtures import synth_elf_core
        core = tmp_path / "t.core"
        core.write_bytes(synth_elf_core.build_core_bytes())
        result = tools.import_raw_dump(session, str(core),
                                       str(tmp_path / "t.msl"),
                                       selection="heap,stack",
                                       exclude="stack")
        assert result["selection"] == "regions=heap"
        assert result["excluded_region_count"] > 0
        assert "warnings" in result

    def test_import_raw_dump_bad_region_types(self, session, tmp_path):
        from memdiver.core.service_errors import CapabilityError
        dump = tmp_path / "test.dump"
        dump.write_bytes(b"\xaa" * 256)
        with pytest.raises(CapabilityError):
            tools.import_raw_dump(session, str(dump), str(tmp_path / "o.msl"),
                                  selection="bogus")


class TestPreviewImport:
    def test_preview_import_raw(self, session, tmp_path):
        dump = tmp_path / "test.dump"
        dump.write_bytes(b"\xaa" * 256)
        result = tools.preview_import(session, str(dump))
        assert result["is_msl"] is False
        assert result["totals"]["unclassified"]["count"] == 1
        assert result["summary"]["excluded_count"] == 0

    def test_preview_import_selection_summary(self, session, tmp_path):
        dump = tmp_path / "test.dump"
        dump.write_bytes(b"\xaa" * 256)
        result = tools.preview_import(session, str(dump), selection="heap")
        assert result["summary"]["excluded_count"] == 1

    def test_preview_import_missing_file(self, session):
        with pytest.raises(FileNotFoundServiceError):
            tools.preview_import(session, "/nonexistent.dump")
