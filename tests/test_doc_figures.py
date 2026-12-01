"""Tests for scripts/build_doc_figures.py (the --check mode needs no LaTeX)."""

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
MODULE_PATH = REPO_ROOT / "scripts" / "build_doc_figures.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("build_doc_figures", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_figures_are_complete_and_referenced():
    """Every source has an SVG, every SVG a source and a referencing page."""
    assert _load_module().check_figures() == []


def test_check_reports_missing_svg_and_orphans(tmp_path, monkeypatch):
    bdf = _load_module()
    docs = tmp_path / "docs"
    (docs / "figures_src" / "heap").mkdir(parents=True)
    (docs / "_static" / "figures" / "heap").mkdir(parents=True)
    (docs / "figures_src" / "heap" / "unrendered.tex").write_text("x")
    (docs / "_static" / "figures" / "heap" / "stray.svg").write_text("<svg/>")
    monkeypatch.setattr(bdf, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(bdf, "DOCS_DIR", docs)
    monkeypatch.setattr(bdf, "SOURCE_ROOT", docs / "figures_src")
    monkeypatch.setattr(bdf, "OUTPUT_ROOT", docs / "_static" / "figures")
    problems = "\n".join(bdf.check_figures())
    assert "missing SVG" in problems and "unrendered.tex" in problems
    assert "orphan SVG" in problems and "not referenced" in problems
    assert bdf.main(["--check"]) == 1


def test_svg_and_source_paths_round_trip():
    bdf = _load_module()
    source = bdf.SOURCE_ROOT / "heap" / "demo.tex"
    assert bdf.source_path_for(bdf.svg_path_for(source)) == source
