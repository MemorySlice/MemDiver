"""``vol3 discover --hold-out``: truthful help (member id, not just a pid), the additive
process-pid -> member resolution, and the synthesized plugin's printed path.

Synthetic data only: tiny ``.msl`` files whose header carries a made-up pid.
"""

import argparse
from argparse import Namespace

import pytest

from memdiver.app import tools_discover as td
from memdiver.cli import vol3_discover as cli
from memdiver.core.service_errors import CapabilityError
from memdiver.core.service_result import ServiceResult
from memdiver.msl.writer import MslWriter


def _msl(path, pid):
    writer = MslWriter(path, pid=pid)
    writer.add_memory_region(0x1000, b"\x00" * 4096)
    writer.write()
    return str(path)


def _members(*paths, process_pids=None):
    pids = process_pids or [None] * len(paths)
    return [{"pid": i, "path": str(p), "process_pid": pp}
            for i, (p, pp) in enumerate(zip(paths, pids))]


def _parser():
    root = argparse.ArgumentParser()
    actions = root.add_subparsers()
    cli.add_discover_parser(actions, str, str)
    return actions.choices["discover"]


# --------------------------------------------------------------------------- help text


def test_hold_out_help_names_the_member_id_not_only_a_pid():
    action = next(a for a in _parser()._actions if a.dest == "hold_out")
    assert action.metavar == "MEMBER"
    assert "dump index" in action.help and "process pid" in action.help


def test_synthesize_help_says_temp_dir_and_move_hint():
    action = next(a for a in _parser()._actions if a.dest == "synth_name")
    assert "temp dir" in action.help and "private data" in action.help


def test_mcp_and_api_describe_hold_out_as_member_id():
    import inspect

    from memdiver.api.routers import vol3
    source = inspect.getsource(vol3.DiscoverRequest)
    assert "dump index" in source and "plugin_path" in source


# --------------------------------------------------------------------------- resolution


def test_default_is_the_last_member(tmp_path):
    members = _members(tmp_path / "a.msl", tmp_path / "b.msl")
    assert td._held_out(members, None) is members[-1]


def test_an_index_keeps_working(tmp_path):
    members = _members(_msl(tmp_path / "a.msl", 336), _msl(tmp_path / "b.msl", 337))
    assert td._held_out(members, 1) is members[1]


def test_an_msl_header_pid_resolves_to_its_member(tmp_path):
    members = _members(_msl(tmp_path / "a.msl", 336), _msl(tmp_path / "b.msl", 337))
    assert td._held_out(members, 336) is members[0]


def test_a_view_process_pid_resolves_to_its_member(tmp_path):
    members = _members(tmp_path / "a.mdview", tmp_path / "b.mdview", process_pids=[500, 501])
    assert td._held_out(members, 501) is members[1]


def test_index_wins_over_a_matching_process_pid(tmp_path):
    members = _members(tmp_path / "a.mdview", tmp_path / "b.mdview", process_pids=[1, 7])
    assert td._held_out(members, 1) is members[1]   # member 1, not the member with pid 1


def test_an_ambiguous_pid_is_refused(tmp_path):
    members = _members(_msl(tmp_path / "a.msl", 336), _msl(tmp_path / "b.msl", 336))
    with pytest.raises(CapabilityError, match="several members") as info:
        td._held_out(members, 336)
    assert info.value.code == "discover.invalid_hold_out"


def test_an_unknown_value_names_the_member_ids(tmp_path):
    members = _members(_msl(tmp_path / "a.msl", 336), _msl(tmp_path / "b.msl", 0))
    with pytest.raises(CapabilityError, match=r"is not a member; pass a member id \[0, 1\]"):
        td._held_out(members, 999)


def test_an_unreadable_or_pidless_msl_is_no_match(tmp_path):
    bogus = tmp_path / "x.msl"
    bogus.write_bytes(b"not an msl")
    assert td._msl_header_pid(str(bogus)) is None
    assert td._msl_header_pid(_msl(tmp_path / "z.msl", 0)) is None
    assert td._msl_header_pid(str(tmp_path / "a.bin")) is None


# --------------------------------------------------------------------------- plugin path


def test_plugin_path_prefers_the_case_store_then_the_temp_py():
    stored = {"stored": {"path": "/case/p.py"}, "export_files": ["/tmp/x/p.py"]}
    assert td._plugin_path(stored) == "/case/p.py"
    temp = {"stored": None, "export_files": ["/tmp/x/p.py", "/tmp/x/p.recipe.json"]}
    assert td._plugin_path(temp) == "/tmp/x/p.py"
    assert td._plugin_path({}) is None


def _run_cli(monkeypatch, synthesis):
    payload = {"verdict": "recovered", "verdict_reason": "r", "members": [], "key_slots": [],
               "synthesis": synthesis}
    monkeypatch.setattr(td, "discover_keys_result", lambda **kw: ServiceResult.ok(payload))
    monkeypatch.setattr(cli, "discover_kwargs", lambda args: {})
    monkeypatch.setattr(cli, "emit", lambda args, data: None)
    return cli.cmd_vol3_discover(Namespace(json=False, output=None, details=False, quiet=False))


def test_cli_prints_the_full_temp_plugin_path_and_the_move_hint(monkeypatch, capsys):
    synthesis = {"status": "done", "plugin_path": "/tmp/memdiver_vol3_synth_x/p.py",
                 "result": {"stored": None}}
    assert _run_cli(monkeypatch, synthesis) == 0
    out = capsys.readouterr().out
    assert "Plugin: /tmp/memdiver_vol3_synth_x/p.py" in out
    assert "Temporary exports" in out


def test_cli_prints_a_stored_path_without_the_move_hint(monkeypatch, capsys):
    synthesis = {"status": "done", "plugin_path": "/case/p.py",
                 "result": {"stored": {"path": "/case/p.py"}}}
    _run_cli(monkeypatch, synthesis)
    out = capsys.readouterr().out
    assert "Plugin: /case/p.py" in out and "Temporary exports" not in out


def test_cli_prints_no_path_for_a_refusal(monkeypatch, capsys):
    _run_cli(monkeypatch, {"status": "refused", "code": "discover.too_few_learners"})
    assert "Plugin written" not in capsys.readouterr().out
