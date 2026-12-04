"""``memdiver.ssh.SSHKeys`` output modes: the text output for ``vol``'s default renderer (the
overview, ``--details`` session blocks, the report listed under ``Files``) and the flat rows
for machine renderers and library use (no report, the overview queued for stderr), plus the
export side effects and vol3's renderers in both modes."""
import json
from types import SimpleNamespace

import pytest

from tests.test_vol3plugins_memdiver_ssh import _openssh_heap
from tests.test_vol3plugins_memdiver_ssh_wireshark import _plugin, _secrets, _targets


@pytest.fixture
def ssh_plugin():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh
    return ssh


@pytest.fixture
def text_mode(ssh_plugin, monkeypatch):
    """Run as ``vol`` with its default ``quick`` renderer: the text output."""
    monkeypatch.setattr(ssh_plugin.cli_epilogue, "text_output_wanted", lambda: True)


@pytest.fixture
def scheduled(ssh_plugin, monkeypatch):
    """Capture ``cli_epilogue.schedule(text, mode)`` calls instead of queueing at exit."""
    calls = []
    monkeypatch.setattr(ssh_plugin.cli_epilogue, "schedule",
                        lambda text, mode="auto": calls.append((text, mode)) or False)
    return calls


def _results(found):
    return [(target, analysis) for target, analysis, _s in found]


def _run(ssh, config, tmp_path, found):
    """``run()`` with ``_analyse`` replaced by the fixture's analyses."""
    plugin = _plugin(ssh, config, tmp_path)
    plugin._analyse = lambda: (plugin._wireshark.extend(found), _results(found))[1]
    return plugin, plugin.run()


def _grid_rows(grid):
    """The ``(level, values)`` rows of a TreeGrid's generator (consumes it)."""
    return list(grid._generator)


def _text(grid):
    """The text output's lines (one per row of its single column)."""
    return [values[0] for _level, values in _grid_rows(grid)]


def _report_path(ssh, tmp_path):
    return tmp_path / ssh.ssh_report.REPORT_FILENAME


# --------------------------------------------------------------------------- requirements

def test_requirements_have_details_and_no_view(ssh_plugin):
    by_name = {r.name: r for r in ssh_plugin.SSHKeys.get_requirements()}
    assert "view" not in by_name and not hasattr(ssh_plugin, "VIEWS")
    for name in ("details", "full_keys", "no_report"):
        assert by_name[name].optional and by_name[name].default is False
    assert "per session" in by_name["details"].description
    assert by_name["full_keys"].description.startswith("--details")
    assert "text output" in by_name["no_report"].description


def test_summary_requirement(ssh_plugin):
    by_name = {r.name: r for r in ssh_plugin.SSHKeys.get_requirements()}
    summary = by_name["summary"]
    assert summary.optional and summary.default == "auto"
    assert list(summary.choices) == list(ssh_plugin.cli_epilogue.MODES)
    assert "stderr" in summary.description and "-r json" in summary.description


# --------------------------------------------------------------------------- machine / library mode

def test_library_mode_returns_the_flat_rows_without_report(ssh_plugin, tmp_path, scheduled):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    assert [c.name for c in grid.columns] == [name for name, _t in ssh_plugin.ROW_COLUMNS]
    rows = _grid_rows(grid)
    assert rows == list(plugin._flat_rows(_results(found)))
    assert all(level == 0 and len(values) == 14 for level, values in rows)
    assert not _report_path(ssh_plugin, tmp_path).exists()
    assert all(export.label != "report" for export in plugin._export_files())


def test_machine_mode_schedules_the_overview(ssh_plugin, tmp_path, scheduled):
    found, _cookies = _targets()
    plugin, _grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    ((text, mode),) = scheduled
    assert mode == "auto"
    data = plugin._summary_input(_results(found))
    overview = ssh_plugin.ssh_summary.overview_lines(data)
    assert text == "\n".join(["", ssh_plugin.TEXT_COLUMN, ""] + overview) + "\n"
    assert "Processes:" in text and "Sessions:" in text and "11595" in text


@pytest.mark.parametrize("mode", ["never", "always"])
def test_summary_option_passes_the_mode(ssh_plugin, tmp_path, scheduled, mode):
    found, _cookies = _targets()
    _run(ssh_plugin, {"summary": mode}, tmp_path, found)
    assert [m for _text, m in scheduled] == [mode]


def test_default_auto_mode_queues_nothing_under_pytest(ssh_plugin, tmp_path):
    """Under pytest ``auto`` is never the vol CLI: no text queued, no atexit callback."""
    epilogue = ssh_plugin.cli_epilogue
    before = (list(epilogue._pending), epilogue._registered)
    found, _cookies = _targets()
    _run(ssh_plugin, {}, tmp_path, found)
    assert (list(epilogue._pending), epilogue._registered) == before


# --------------------------------------------------------------------------- text mode

def test_text_mode_is_one_column_of_overview_lines(ssh_plugin, tmp_path, text_mode,
                                                    scheduled):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    assert [(c.name, c.type) for c in grid.columns] == [(ssh_plugin.TEXT_COLUMN, str)]
    lines = _text(grid)
    assert lines[0].startswith("Processes:")   # the renderer adds the blank line after the title
    assert any(line.startswith("Sessions:") for line in lines)
    assert not any(line.startswith("Session 1") for line in lines)   # no --details
    assert scheduled == []                                           # no stderr epilogue


def test_text_mode_writes_the_report_and_lists_it_last(ssh_plugin, tmp_path, text_mode,
                                                        scheduled):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    lines = _text(grid)
    assert _report_path(ssh_plugin, tmp_path).exists()
    files = lines[lines.index("Files:") + 1:]
    assert files[0].strip().startswith("Key log:") and ssh_plugin.WIRESHARK_KEYLOG in files[0]
    assert files[-1].strip().startswith("Report:")
    assert ssh_plugin.ssh_report.REPORT_FILENAME in files[-1]
    data = plugin._summary_input(_results(found))
    assert lines == ssh_plugin.ssh_summary.overview_lines(data)


def test_text_mode_no_report(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"no_report": True}, tmp_path, found)
    assert not _report_path(ssh_plugin, tmp_path).exists()
    assert "Files:" not in _text(grid)


def test_details_adds_the_session_blocks(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"details": True}, tmp_path, found)
    lines = _text(grid)
    assert "Session 1" in lines
    data = plugin._summary_input(_results(found))
    details = ssh_plugin.ssh_text.detail_lines(data.sessions, data)
    assert lines == ssh_plugin.ssh_summary.overview_lines(data) + details + [
        "", ssh_plugin.cli_epilogue.export_hint("wireshark"),
    ]


@pytest.mark.parametrize("full_keys", [False, True])
def test_full_keys_shows_full_hex_in_details(ssh_plugin, tmp_path, text_mode, full_keys):
    found, _cookies = _targets()
    config = {"details": True, "full_keys": full_keys, "no_report": True}
    _plugin_obj, grid = _run(ssh_plugin, config, tmp_path, found)
    text = "\n".join(_text(grid))
    key = next(r for _t, a, _s in found for r in a.rows if len(r.key) >= 16)
    assert (key.key.hex() in text) is full_keys


def test_report_content(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    content = _report_path(ssh_plugin, tmp_path).read_text("utf-8")
    key = next(r for _t, a, _s in found for r in a.rows if len(r.key) >= 16)
    assert key.key.hex() in content                    # full key hex
    assert "wireshark-export written" in content       # the verbose export notes
    assert "Legend" in content and "process:11595" in content   # legend, scopes


def test_report_starts_with_the_overview(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    lines = _report_path(ssh_plugin, tmp_path).read_text("utf-8").split("\n")
    assert lines[0].startswith(ssh_plugin.ssh_report.TITLE)
    assert lines[1] == "" and lines[2].startswith("Processes:")
    head = lines[:lines.index("Session #1")] if "Session #1" in lines else lines
    files = [line for line in head if line.strip().startswith("Key log:")]
    assert files and ssh_plugin.WIRESHARK_KEYLOG in files[0]
    assert not any(line.strip().startswith("Report:") for line in head)   # not itself


def test_report_file_names_the_renamed_path(ssh_plugin, tmp_path, text_mode):
    """vol3 renames a clashing output (x.txt -> x-1.txt): the overview names the actual file."""
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {}, tmp_path)

    class Handle(object):
        def __init__(self, name):
            self.preferred_filename, self._name = name, str(tmp_path / "tmp_x.vol3")

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            self.preferred_filename = "ssh_keys.report-1.txt"

        def write(self, _data):
            pass

    plugin.open = Handle
    plugin.run = ssh_plugin.SSHKeys.run.__get__(plugin)
    plugin._analyse = lambda: _results(found)
    plugin.run()
    (report,) = plugin._export_files()
    assert report == ssh_plugin.ssh_summary.ExportFile(
        "report", str(tmp_path / "ssh_keys.report-1.txt"), ssh_plugin.REPORT_DETAIL)


def test_summary_files_in_write_order_report_last(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {"export": "keylog"}, tmp_path)
    plugin._analyse = lambda: _results(found)
    summaries = [{"kind": "packet-export", "option": "--dump-packets", "status": "written",
                  "packets": 3, "path": "/p.json", "reason": "ok"},
                 {"kind": "pcap-export", "option": "--dump-pcap", "status": "refused",
                  "packets": 0, "path": "/x.pcapng", "reason": "no records"}]
    plugin._write_packet_exports = lambda _results: setattr(plugin, "_dump_summaries", summaries)
    plugin.run()
    files = plugin._summary_input(_results(found)).files
    assert [f.label for f in files] == ["keylog", "packets", "pcap", "report"]
    assert files[1].detail == "3 packets" and files[3].detail == ssh_plugin.REPORT_DETAIL
    assert files[2] == ssh_plugin.ssh_summary.ExportFile(
        "pcap", ssh_plugin.ssh_summary.NOT_WRITTEN_PATH, "refused: no records")
    assert files[0].detail.endswith(" lines") or files[0].detail.endswith(" line")


def test_refused_pcap_reason_in_overview_with_no_report(ssh_plugin, tmp_path, text_mode):
    """--no-report: the refusal reason is still shown, in the Files section."""
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {"no_report": True, "dump_pcap": True}, tmp_path)
    plugin._analyse = lambda: _results(found)
    summaries = [{"kind": "pcap-export", "option": "--dump-pcap", "status": "refused",
                  "packets": 0, "path": "/x.pcapng", "reason": "output exists: /x.pcapng"}]
    plugin._write_packet_exports = lambda _results: setattr(plugin, "_dump_summaries", summaries)
    lines = _text(plugin.run())
    assert [f.label for f in plugin._summary_input(_results(found)).files] == ["pcap"]
    assert lines[-2:] == ["Files:", "  PCAP:      not written (refused: output exists: /x.pcapng)"]


# --------------------------------------------------------------------------- both modes

@pytest.mark.parametrize("text", [False, True])
def test_export_file_is_written_in_both_modes(ssh_plugin, tmp_path, monkeypatch, text):
    monkeypatch.setattr(ssh_plugin.cli_epilogue, "text_output_wanted", lambda: text)
    found, _cookies = _targets()
    _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    assert (tmp_path / ssh_plugin.WIRESHARK_KEYLOG).exists()


@pytest.mark.parametrize("renderer", ["PrettyTextRenderer", "JsonRenderer", "CSVRenderer"])
def test_machine_renderers_accept_the_flat_rows(ssh_plugin, tmp_path, capsys, scheduled,
                                                 renderer):
    from volatility3.cli import text_renderer
    found, _cookies = _targets()
    grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)[1]
    getattr(text_renderer, renderer)().render(grid)
    out = capsys.readouterr()
    assert "wireshark" in out.out and "Processes:" not in out.out + out.err
    if renderer == "JsonRenderer":
        document = json.loads(out.out)
        assert document and set(document[0]) >= {"PID", "KeyHex", "Proven"}


def test_quick_renderer_prints_the_text_output(ssh_plugin, tmp_path, capsys, text_mode):
    from volatility3.cli import text_renderer
    found, _cookies = _targets()
    grid = _run(ssh_plugin, {"details": True, "no_report": True}, tmp_path, found)[1]
    text_renderer.QuickTextRenderer().render(grid)
    out = capsys.readouterr().out
    assert ssh_plugin.TEXT_COLUMN in out and "Processes:" in out and "Session 1" in out


# --------------------------------------------------------------------------- helpers

def test_dump_file_is_short(ssh_plugin):
    written = {"kind": "pcap-export", "option": "--dump-pcap", "status": "written",
               "packets": 12, "path": "/x.pcapng", "reason": "ok"}
    refused = dict(written, status="refused", packets=0, reason="no records")
    assert ssh_plugin.SSHKeys._dump_file(written) == ssh_plugin.ssh_summary.ExportFile(
        "pcap", "/x.pcapng", "12 packets")
    assert ssh_plugin.SSHKeys._dump_file(dict(written, option="--dump-packets", packets=1)) == \
        ssh_plugin.ssh_summary.ExportFile("packets", "/x.pcapng", "1 packet")
    assert ssh_plugin.SSHKeys._dump_file(refused) == ssh_plugin.ssh_summary.ExportFile(
        "pcap", ssh_plugin.ssh_summary.NOT_WRITTEN_PATH, "refused: no records")


def test_dump_file_shortens_a_long_refusal(ssh_plugin):
    reason = "export failed: " + " ".join(["word"] * 60)
    refused = {"kind": "pcap-export", "option": "--dump-pcap", "status": "refused",
               "packets": 0, "path": "/x.pcapng", "reason": reason}
    detail = ssh_plugin.SSHKeys._dump_file(refused).detail
    assert detail.startswith("refused: export failed: word") and detail.endswith("...")
    assert len(detail) <= len("refused: ") + ssh_plugin.ssh_summary.REASON_MAX


def test_report_footer_carries_dump_rows(ssh_plugin, tmp_path):
    plugin = _plugin(ssh_plugin, {}, tmp_path)
    summary = {"kind": "pcap-export", "option": "--dump-pcap", "status": "refused",
               "packets": 0, "path": "/x.pcapng", "reason": "no records"}
    plugin._dump_summaries = [summary]
    flat = plugin._dump_row(summary)
    assert plugin._footer_lines() == ["pcap-export refused /x.pcapng: %s" % flat[13]]


def test_display_path_is_relative_below_the_working_directory(tmp_path, monkeypatch):
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh as ssh_plugin
    monkeypatch.chdir(tmp_path)
    inside = str(tmp_path / "out" / "ssh_keys.report.txt")
    assert ssh_plugin.display_path(inside) == "out/ssh_keys.report.txt".replace("/", __import__("os").sep)
    outside = str(tmp_path.parent / "elsewhere.txt")
    assert ssh_plugin.display_path(outside) == outside


# --------------------------------------------------------------------------- overview input

def test_summary_input_of_the_wireshark_fixture(ssh_plugin, tmp_path, scheduled):
    found, _cookies = _targets()
    plugin, _grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    data = plugin._summary_input(_results(found))
    entries = [(t.pid, t.name, r) for t, a, _s in found for r in a.rows]
    assert data.sessions == ssh_plugin.ssh_view.group_sessions(entries)
    assert (data.processes_scanned, data.processes_analysed) == (2, 2)
    assert data.exported_pids == {11595} and data.no_cookie_pids == frozenset()
    assert data.files == (ssh_plugin.ssh_summary.ExportFile(
        "wireshark", plugin._written_path(ssh_plugin.WIRESHARK_KEYLOG), "2 SHARED_SECRET lines"),)


def test_summary_without_wireshark_has_no_exported_pids(ssh_plugin, tmp_path, text_mode):
    found, _cookies = _targets()
    plugin, _grid = _run(ssh_plugin, {"export": "json"}, tmp_path, found)
    data = plugin._summary_input(_results(found))
    assert data.exported_pids is None and data.no_cookie_pids == frozenset()
    keys = sum(1 for _t, a, _s in found for r in a.rows if plugin._exportable(r))
    assert [(f.label, f.detail) for f in data.files] == [
        ("json", "%d keys" % keys), ("report", ssh_plugin.REPORT_DETAIL)]


def test_summary_pids_from_the_wireshark_fixture(ssh_plugin, tmp_path, scheduled):
    """A proven K with a located cookie is exported; a resident OpenSSH K without a cookie is a
    no-cookie pid; a process without K is neither."""
    found, _cookies = _targets()
    heap, _d = _openssh_heap(k_resident=True)
    analysis, secrets = _secrets(heap.memory(), "ssh")
    found.append((SimpleNamespace(pid=12000, name="ssh", scope="process:12000"), analysis,
                  secrets))
    plugin, _grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    data = plugin._summary_input(_results(found))
    assert data.exported_pids == {11595}
    assert data.no_cookie_pids == frozenset({12000})
    flat = [v for _l, v in plugin._wireshark_rows() if v[5] == "wireshark-secret"]
    assert {v[0] for v in flat if v[11] == "exported"} == data.exported_pids
    assert {v[0] for v in flat if v[11] == "not-exported"} == data.no_cookie_pids


def test_analyse_counts_processes_in_scope_and_analysed(ssh_plugin, tmp_path, monkeypatch):
    targets = [SimpleNamespace(pid=pid, name="ssh", scope="process:%d" % pid, layer_name="l")
               for pid in (1, 2, 3)]
    plugin = _plugin(ssh_plugin, {}, tmp_path)
    plugin._targets = lambda: targets
    plugin._prefilter = True
    plugin._context = None
    plugin._bind_peers = lambda _results: None
    engine = ssh_plugin.ssh_engine
    monkeypatch.setattr(ssh_plugin.process_scope, "target_segments", lambda *_a: _a[-1].pid)
    monkeypatch.setattr(engine, "Memory", lambda pid: SimpleNamespace(pid=pid, size=0))
    monkeypatch.setattr(engine, "holds_ssh_marker", lambda memory: memory.pid != 2)
    monkeypatch.setattr(engine, "analyze", lambda *_a, **_k: SimpleNamespace(
        rows=[], stats="", role="client"))
    results = plugin._analyse()
    assert [t.pid for t, _a in results] == [1, 3]
    data = plugin._summary_input(results)
    assert (data.processes_scanned, data.processes_analysed) == (3, 2)
