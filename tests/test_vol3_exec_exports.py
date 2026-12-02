"""Per-run export directories of ``vol3 exec-view`` and their download route.

A fake ``vol.py`` writes one file into the ``-o`` directory it is given, like a
plugin run with ``--export``. Covers directory creation under the server home,
the ``exports`` listing, the sandboxed download (traversal, symlink, bad run id),
an explicit ``out_dir`` that still works, and the vol-exact plugin name rule.
"""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import quote

import pytest

from memdiver.app import vol3_exports
from memdiver.app import vol3_view_exec as V
from memdiver.core.image.view_descriptor import ViewKind
from memdiver.core.service_errors import CapabilityError

from tests.test_vol3_exec_view import _isf, _view  # noqa: F401  (shared fixtures' helpers)
from tests.test_vol3_exec_view import _isolated_home, client  # noqa: F401

FAKE_EXPORTING_VOL = '''\
import json, pathlib, sys
argv = sys.argv[1:]
out = pathlib.Path(argv[argv.index("-o") + 1])
(out / "keys.log").write_text("SECRET")
print(json.dumps([{"argv": argv}]))
'''
FAKE_SILENT_VOL = '''\
import json, sys
print(json.dumps([{"argv": sys.argv[1:]}]))
'''


def _launcher(tmp_path, source):
    path = tmp_path / "bin" / "vol.py"
    path.parent.mkdir(exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return str(path)


@pytest.fixture
def exporting_vol(tmp_path):
    return _launcher(tmp_path, FAKE_EXPORTING_VOL)


def _run(view, vol, plugin="memdiver.ssh.SSHKeys", **kwargs):
    return V.vol3_exec_view_result(plugin, view, vol_bin=vol, vol_python=sys.executable,
                                   **kwargs).payload


def test_run_without_out_dir_gets_its_own_export_dir_and_listing(tmp_path, exporting_vol):
    payload = _run(_view(tmp_path / "case"), exporting_vol)
    (entry,) = payload["exports"]
    run_id = entry["download_url"].split("/")[-2]
    assert entry["name"] == "keys.log" and entry["size"] == len("SECRET")
    assert entry["download_url"] == f"/api/vol3/exports/{run_id}/keys.log"
    run_dir = tmp_path / "xdg" / "memdiver" / "exports" / run_id
    assert (run_dir / "keys.log").read_text() == "SECRET"
    assert payload["out_dir"] == str(run_dir.resolve())
    assert payload["output_files"] == ["keys.log"]


def test_two_runs_get_two_directories(tmp_path, exporting_vol):
    view = _view(tmp_path / "case")
    first, second = (_run(view, exporting_vol)["exports"][0]["download_url"] for _ in range(2))
    assert first != second


def test_run_that_writes_nothing_leaves_no_directory(tmp_path):
    silent = _launcher(tmp_path, FAKE_SILENT_VOL)
    payload = _run(_view(tmp_path / "case"), silent)
    assert payload["exports"] == [] and payload["out_dir"] is None
    assert list(vol3_exports.exports_root().iterdir()) == []


def test_explicit_out_dir_is_used_and_not_listed(tmp_path, exporting_vol):
    target = tmp_path / "mine"
    payload = _run(_view(tmp_path / "case"), exporting_vol, out_dir=str(target))
    assert (target / "keys.log").read_text() == "SECRET"
    assert payload["exports"] == [] and payload["out_dir"] == str(target.resolve())
    assert not vol3_exports.exports_root().exists() or not list(vol3_exports.exports_root().iterdir())


def _fresh_run(tmp_path, vol):
    view = _view(tmp_path / "case", view=ViewKind.KERNEL)
    return _run(view, vol)["exports"][0]["download_url"].split("/")[-2]


def test_download_serves_the_file(client, tmp_path, exporting_vol):
    run_id = _fresh_run(tmp_path, exporting_vol)
    resp = client.get(f"/api/vol3/exports/{run_id}/keys.log")
    assert resp.status_code == 200 and resp.content == b"SECRET"
    assert "attachment" in resp.headers["content-disposition"]


@pytest.mark.parametrize("name", ["..%2F..%2Fsecret", "%2E%2E", "missing.log", "..%5Csecret"])
def test_download_refuses_traversal_and_unknown_files(client, tmp_path, exporting_vol, name):
    run_id = _fresh_run(tmp_path, exporting_vol)
    (tmp_path / "xdg" / "memdiver" / "secret").write_text("no")
    assert client.get(f"/api/vol3/exports/{run_id}/{name}").status_code in (400, 404)


def test_download_refuses_a_symlink_out_of_the_run_dir(client, tmp_path, exporting_vol):
    run_id = _fresh_run(tmp_path, exporting_vol)
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    (vol3_exports.exports_root() / run_id / "link.txt").symlink_to(outside)
    assert client.get(f"/api/vol3/exports/{run_id}/link.txt").status_code == 404


@pytest.mark.parametrize("run_id", ["x", "../exports", "A" * 32, ""])
def test_download_refuses_a_run_id_that_was_not_generated(tmp_path, run_id):
    with pytest.raises(CapabilityError) as caught:
        vol3_exports.resolve_export(run_id, "keys.log")
    assert caught.value.code == vol3_exports.BAD_RUN


def test_listing_urls_quote_file_names(tmp_path):
    run_id, directory = vol3_exports.new_export_run()
    (directory / "a b.json").write_text("{}")
    (entry,) = vol3_exports.list_exports(run_id, directory)
    assert entry["download_url"].endswith("/" + quote("a b.json", safe=""))


# -- plugin name resolved the way vol does -------------------------------------------

def test_short_name_matching_two_plugins_is_refused_like_vol(tmp_path, exporting_vol):
    view = _view(tmp_path / "case")
    with pytest.raises(CapabilityError) as caught:
        _run(view, exporting_vol, plugin="memdiver.ssh")
    assert caught.value.code == V.AMBIGUOUS_PLUGIN
    assert "memdiver.ssh.SSHKeys" in caught.value.message
    with pytest.raises(CapabilityError) as pre:
        V.preflight_exec_view("memdiver.ssh", view, vol_bin=exporting_vol,
                              vol_python=sys.executable)
    assert pre.value.code == V.AMBIGUOUS_PLUGIN


def test_full_name_and_unique_prefix_are_accepted(tmp_path, exporting_vol):
    view = _view(tmp_path / "case")
    for name in ("memdiver.ssh.SSHKeys", "memdiver.ssh_hostkeys", "linux.dmcrypt"):
        assert _run(view, exporting_vol, plugin=name)["ok"] is True
        V.preflight_exec_view(name, view, vol_bin=exporting_vol, vol_python=sys.executable)


def test_pid_argument_is_not_looked_up_through_an_ambiguous_name():
    from memdiver.engine.vol3_plugin_scan import find_plugin, scan_plugin_dir

    plugins = scan_plugin_dir(V._bundled_plugin_dir())
    assert find_plugin("memdiver.ssh", plugins) is None
    assert find_plugin("memdiver.ssh.SSHKeys", plugins).name == "memdiver.ssh.SSHKeys"
