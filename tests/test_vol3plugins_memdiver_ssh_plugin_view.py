"""``memdiver.ssh.SSHKeys --view sessions|rows``: the session tree, its footer, and that the
export side effects and vol3's renderers work the same in both views."""
import json

import pytest

from tests.test_vol3plugins_memdiver_ssh_wireshark import _plugin, _targets


@pytest.fixture
def ssh_plugin():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh
    return ssh


def _results(found):
    return [(target, analysis) for target, analysis, _s in found]


def _run(ssh, config, tmp_path, found):
    """``run()`` with ``_analyse`` replaced by the fixture's analyses."""
    plugin = _plugin(ssh, config, tmp_path)
    plugin._analyse = lambda: (plugin._wireshark.extend(found), _results(found))[1]
    return plugin, plugin.run()


def _assert_levels_valid(rows):
    previous = -1
    for level, _values in rows:
        assert level >= 0 and level <= previous + 1
        previous = level


def test_view_requirements(ssh_plugin):
    by_name = {r.name: r for r in ssh_plugin.SSHKeys.get_requirements()}
    assert by_name["view"].choices == ["sessions", "rows"] and by_name["view"].optional
    assert by_name["view"].default == "sessions"
    assert by_name["full_keys"].optional and by_name["full_keys"].default is False


def test_default_view_is_the_session_tree(ssh_plugin, tmp_path):
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {}, tmp_path)
    rows = list(plugin._generator(_results(found)))
    assert rows == list(plugin._session_rows(_results(found)))
    _assert_levels_valid(rows)
    width = len(ssh_plugin.ssh_view.SESSION_COLUMNS)
    assert all(len(values) == width for _level, values in rows)
    assert rows[0][0] == 0 and rows[0][1][3] == "session"
    assert ssh_plugin.ssh_view.LEGEND.endswith(rows[-1][1][-1])
    from volatility3.framework.renderers import NotApplicableValue
    session = rows[0][1]
    assert isinstance(session[5], NotApplicableValue) and isinstance(session[6], NotApplicableValue)


def test_rows_view_is_the_flat_table(ssh_plugin, tmp_path):
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {"view": "rows"}, tmp_path)
    rows = list(plugin._generator(_results(found)))
    assert rows == list(plugin._flat_rows(_results(found)))
    assert all(level == 0 and len(values) == 14 for level, values in rows)


def test_sessions_footer_condenses_wireshark_rows(ssh_plugin, tmp_path):
    """--no-report keeps the verbose notes and the legend in the table (nothing is lost)."""
    found, _cookies = _targets()
    plugin = _plugin(ssh_plugin, {"export": "wireshark", "no_report": True}, tmp_path)
    plugin._wireshark = found
    notes = [values[-1] for level, values in plugin._generator(_results(found)) if level == 1
             and values[3] == "note"]
    text = " ".join(notes)
    assert "wireshark: 1 proven K exported (pids 11595); 0 not exported" in text
    assert "wireshark-export written %s" % ssh_plugin.WIRESHARK_KEYLOG in text
    assert "openssh: pid 10000" in text
    assert "tier A = KDF" in text
    flat = repr(list(plugin._generator(_results(found))))
    assert found[0][2][0].secret.hex() not in flat


def _notes(grid_rows):
    return [values[-1] for level, values in grid_rows if level == 1 and values[3] == "note"]


def test_sessions_view_writes_report_and_short_footer(ssh_plugin, tmp_path):
    found, _cookies = _targets()
    plugin, grid = _run(ssh_plugin, {"export": "wireshark"}, tmp_path, found)
    report = tmp_path / ssh_plugin.ssh_report.REPORT_FILENAME
    assert report.exists()
    content = report.read_text("utf-8")
    key = next(r for _t, a, _s in found for r in a.rows if len(r.key) >= 16)
    assert key.key.hex() in content                    # full key hex
    assert "wireshark-export written" in content       # the verbose export notes
    assert "Legend" in content and "process:11595" in content   # legend, scopes
    notes = _notes(plugin._generator(_results(found)))
    assert notes[-1] == ssh_plugin.ssh_report.REPORT_FILENAME   # the path, whole, last
    assert " ".join(notes[-2:]) == ssh_plugin.REPORT_NOTE + ssh_plugin.ssh_report.REPORT_FILENAME
    text = " ".join(notes)
    assert text.startswith("wireshark: 2 lines, 1 proven K -> %s " % ssh_plugin.WIRESHARK_KEYLOG)
    assert "tier A = KDF" not in text and "class D" not in text
    assert "wireshark-export" not in text
    assert all(len(n) <= ssh_plugin.ssh_view.FOOTER_WIDTH for n in notes if "/" not in n)


@pytest.mark.parametrize("config", [{"view": "rows"}, {"no_report": True}])
def test_report_not_written(ssh_plugin, tmp_path, config):
    found, _cookies = _targets()
    plugin, _grid = _run(ssh_plugin, dict(config), tmp_path, found)
    assert not (tmp_path / ssh_plugin.ssh_report.REPORT_FILENAME).exists()
    if config.get("no_report"):
        notes = _notes(plugin._generator(_results(found)))
        assert not any(n.startswith("full keys") for n in notes)


def test_report_note_names_the_renamed_path(ssh_plugin, tmp_path):
    """vol3 renames a clashing output (x.txt -> x-1.txt): the note names the actual file."""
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
    notes = _notes(plugin._generator(_results(found)))
    path = str(tmp_path / "ssh_keys.report-1.txt")
    assert notes[-1] == path   # a path is never split across notes
    assert " ".join(notes[-2:]) == ssh_plugin.REPORT_NOTE + path


def test_dump_note_is_short(ssh_plugin):
    written = {"kind": "pcap-export", "option": "--dump-pcap", "status": "written",
               "packets": 12, "path": "/x.pcapng", "reason": "ok"}
    refused = dict(written, status="refused", packets=0, reason="no records")
    assert ssh_plugin.SSHKeys._dump_note(written) == "pcap: 12 packets -> /x.pcapng"
    assert ssh_plugin.SSHKeys._dump_note(refused) == "pcap refused: no records"


def test_no_report_requirement(ssh_plugin):
    by_name = {r.name: r for r in ssh_plugin.SSHKeys.get_requirements()}
    assert by_name["no_report"].optional and by_name["no_report"].default is False


def test_sessions_footer_carries_dump_rows(ssh_plugin, tmp_path):
    plugin = _plugin(ssh_plugin, {}, tmp_path)
    summary = {"kind": "pcap-export", "option": "--dump-pcap", "status": "refused",
               "packets": 0, "path": "/x.pcapng", "reason": "no records"}
    plugin._dump_summaries = [summary]
    flat = plugin._dump_row(summary)
    assert plugin._footer_lines() == ["pcap-export refused /x.pcapng: %s" % flat[13]]


@pytest.mark.parametrize("view", ["sessions", "rows"])
def test_export_file_is_written_in_both_views(ssh_plugin, tmp_path, view):
    found, _cookies = _targets()
    _plugin_obj, grid = _run(ssh_plugin, {"export": "wireshark", "view": view}, tmp_path, found)
    assert (tmp_path / ssh_plugin.WIRESHARK_KEYLOG).exists()
    names = [column.name for column in grid.columns]
    if view == "rows":
        assert names == [name for name, _t in ssh_plugin.ROW_COLUMNS]
    else:
        assert names == [name for name, _t in ssh_plugin.ssh_view.SESSION_COLUMNS]


@pytest.mark.parametrize("view", ["sessions", "rows"])
def test_vol3_renderers_accept_both_views(ssh_plugin, tmp_path, capsys, view):
    """``-r pretty`` and ``-r json`` populate the grid (level jumps, column types)."""
    from volatility3.cli import text_renderer
    found, _cookies = _targets()
    config = {"export": "wireshark", "view": view}
    text_renderer.PrettyTextRenderer().render(_run(ssh_plugin, config, tmp_path, found)[1])
    pretty = capsys.readouterr().out
    assert "wireshark" in pretty
    text_renderer.JsonRenderer().render(_run(ssh_plugin, config, tmp_path, found)[1])
    document = json.loads(capsys.readouterr().out)
    assert isinstance(document, list) and document
    if view == "sessions":
        assert "N/A" in pretty and " 0x0 " not in pretty
        session = document[0]
        assert session["Key"] == "session"
        assert session["Value"] is None and session["Address"] is None
        assert max(len(line) for line in pretty.splitlines()) <= 190  # was ~268, then 210
        assert "tier A = KDF" not in pretty
        assert pretty.rstrip().splitlines()[-1].rstrip().endswith("ssh_keys.report.txt")


def test_display_path_is_relative_below_the_working_directory(tmp_path, monkeypatch):
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh as ssh_plugin
    monkeypatch.chdir(tmp_path)
    inside = str(tmp_path / "out" / "ssh_keys.report.txt")
    assert ssh_plugin.display_path(inside) == "out/ssh_keys.report.txt".replace("/", __import__("os").sep)
    outside = str(tmp_path.parent / "elsewhere.txt")
    assert ssh_plugin.display_path(outside) == outside
