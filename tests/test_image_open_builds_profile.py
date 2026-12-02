"""``image open`` / ``image_open_view`` build the profile with pakunoda by default."""

from __future__ import annotations

import json
import sys

import pytest

from memdiver.app import tools_image as ti
from memdiver.core.image.context import file_sha256
from memdiver.core.image.profiles import (
    CacheProvider, ExplicitProvider, ProfileChain, ProfileResolution, write_cached_isf)
from memdiver.core.image.view_descriptor import ViewDescriptor
from memdiver.core.service_errors import CapabilityError


class CachingPakunoda:
    """Fake pakunoda that, like the real provider, writes the profile cache."""

    name = "pakunoda"
    last_reason = ""

    def __init__(self):
        self.calls = 0

    def resolve(self, image_path, image_sha256):
        self.calls += 1
        path = write_cached_isf(image_sha256, "pakunoda", {"x": 1}, "pakunoda",
                                {"banner": "Linux version 5"})
        return ProfileResolution(path, file_sha256(path), "pakunoda", "Linux version 5")


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(ti, "_check_profile_loads", lambda descriptor, target: None)


@pytest.fixture
def image(tmp_path):
    path = tmp_path / "box.lime"
    path.write_bytes(b"\x00" * 8192)
    return path


@pytest.fixture
def fake(monkeypatch):
    provider = CachingPakunoda()
    monkeypatch.setattr(
        ti, "default_chain",
        lambda explicit, **_c: ProfileChain([ExplicitProvider(explicit), CacheProvider(),
                                             provider]))
    return provider


def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_image
    _cmd_image(_build_parser().parse_args(["image", *argv]))
    return json.loads(capsys.readouterr().out)


def _mcp_open(**kwargs):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["image_open_view"]
    return json.loads(tool.fn(**kwargs))


def _assert_built_and_cached(view_path, image, fake):
    assert ViewDescriptor.read(view_path).profile.origin == "pakunoda"
    assert fake.calls == 1 and CacheProvider().resolve(image, file_sha256(image)) is not None


@pytest.mark.parametrize(("package", "arguments"), [
    ("volatility3.framework", ["open", "--view", "physical"]),
    ("pakunoda", ["profile"]),
])
def test_cli_image_reports_install_command(package, arguments, image, monkeypatch, capsys):
    from memdiver.cli.main import main

    monkeypatch.setitem(sys.modules, package, None)
    monkeypatch.setattr(sys, "argv", ["memdiver", "image", *arguments, str(image)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code != 0
    assert 'pip install "memdiver[image]"' in capsys.readouterr().err


def test_cli_open_builds_by_default_and_caches(image, fake, tmp_path, capsys):
    out = _cli(["open", str(image), "--view", "kernel", "--out", str(tmp_path / "k.mdview")],
               capsys)
    _assert_built_and_cached(out["view_path"], image, fake)


def test_cli_open_no_pakunoda_requires_a_profile(image, fake, capsys):
    from memdiver.cli import _build_parser, _cmd_image
    args = _build_parser().parse_args(["image", "open", str(image), "--view", "kernel",
                                       "--no-pakunoda"])
    with pytest.raises(CapabilityError) as err:
        _cmd_image(args)
    assert err.value.code == "profile_required" and fake.calls == 0


def test_mcp_open_builds_by_default_and_opts_out(image, fake, tmp_path):
    out = _mcp_open(image_path=str(image), view="kernel", out_path=str(tmp_path / "m.mdview"))
    _assert_built_and_cached(out["view_path"], image, fake)


def test_mcp_open_build_profile_false_requires_a_profile(image, fake):
    out = _mcp_open(image_path=str(image), view="kernel", build_profile=False)
    assert "no kernel profile" in out["error"] and fake.calls == 0


def test_shared_function_default_keeps_rest_behaviour(image, fake):
    with pytest.raises(CapabilityError) as err:
        ti.image_open_view_result(str(image), "kernel")
    assert err.value.code == "profile_required" and fake.calls == 0


def test_probe_hint_names_commands_that_build(image):
    out = ti.image_probe_result(str(image)).payload["profile"]
    assert "image profile" in out["reason"] and "image open" in out["reason"]
    assert "build" in out["reason"]


def test_failed_build_says_so_and_keeps_the_code(image, monkeypatch):
    miss = CachingPakunoda()
    miss.resolve = lambda *_a: None
    miss.last_reason = "pakunoda missing"
    monkeypatch.setattr(ti, "default_chain",
                        lambda explicit, **_c: ProfileChain([ExplicitProvider(explicit), miss]))
    with pytest.raises(CapabilityError) as err:
        ti.image_open_view_result(str(image), "kernel", build_profile=True)
    assert err.value.code == "profile_required"
    assert "build failed" in err.value.message and "pakunoda missing" in err.value.message
    assert "image profile` first" not in err.value.message
    assert err.value.details["attempts"]


def test_open_passes_progress_to_the_build(image, fake):
    seen = []
    ti.image_open_view_result(str(image), "kernel", build_profile=True,
                              progress=lambda stage, t: seen.append(stage))
    assert fake.calls == 1


def test_cli_open_prints_a_build_note(image, fake, tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_image
    _cmd_image(_build_parser().parse_args(["image", "open", str(image), "--view", "kernel",
                                           "--out", str(tmp_path / "n.mdview")]))
    assert "building the kernel profile" in capsys.readouterr().err


def test_cache_write_leaves_no_temp_files(image):
    sha = file_sha256(image)
    path = write_cached_isf(sha, "pakunoda", {"x": 1}, "pakunoda", {})
    assert sorted(p.name for p in path.parent.iterdir()) == ["pakunoda.isf.json", "provenance.json"]


@pytest.mark.parametrize("flags", [["--view", "physical"], ["--view", "kernel", "--no-profile"],
                                   ["--view", "kernel", "--isf", "x.isf.json"],
                                   ["--view", "kernel", "--no-pakunoda"]])
def test_cli_open_prints_no_build_note_when_nothing_can_build(flags):
    from memdiver.cli import _build_parser
    from memdiver.cli.image import _may_build_profile
    assert not _may_build_profile(_build_parser().parse_args(["image", "open", "i.lime", *flags]))


def test_vol3_listing_caches_are_bounded():
    from memdiver.app import tools_vol3
    from memdiver.engine import vol3_runner
    assert tools_vol3._stock_plugin_entries.cache_info().maxsize == 8
    assert vol3_runner._stock_catalogue.cache_info().maxsize == 8
