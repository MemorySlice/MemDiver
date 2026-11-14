"""process_scope.targets on an image without symbols: a logged, named refusal, not a traceback."""
import logging
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402


def test_image_without_a_kernel_is_refused_by_name_and_yields_no_targets(monkeypatch, caplog):
    layer = SimpleNamespace(metadata={})
    context = SimpleNamespace(layers={"base": layer})
    monkeypatch.setattr(process_scope, "base_layer", lambda *_: "base")
    monkeypatch.setattr(process_scope, "kernel_module", lambda *_: None)
    with caplog.at_level(logging.ERROR, logger=process_scope.vollog.name):
        assert process_scope.targets(context, {}, "memdiver.ssh", lambda comm: True) == []
    assert "memdiver.ssh refused" in caplog.text and "symbols" in caplog.text
