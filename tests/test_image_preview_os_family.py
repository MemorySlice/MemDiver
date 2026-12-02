"""The view facts block reports the profile's OS family, so a client need not fetch the plugin catalogue."""
import json

from memdiver.app.image_preview import view_block
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind

SHA = "0" * 64


def _descriptor(isf_name: str) -> ViewDescriptor:
    return ViewDescriptor("img.raw", SHA, ViewKind.IMAGE, profile=ProfileRef(isf_name))


def _write_isf(path, os_block: str) -> None:
    path.write_text(json.dumps({"metadata": {os_block: {"symbols": []}}, "symbols": {}}))


def test_view_block_reports_the_isf_os_family(tmp_path):
    _write_isf(tmp_path / "win.json", "windows")
    block = view_block(_descriptor("win.json"), tmp_path / "x.mdview")
    assert block["os_family"] == "windows"


def test_view_block_os_family_is_none_without_a_readable_isf(tmp_path):
    assert view_block(_descriptor("missing.json"), tmp_path / "x.mdview")["os_family"] is None
