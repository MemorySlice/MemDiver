#!/usr/bin/env python3
"""Render the TikZ documentation figures to committed SVGs.

Sources live in ``docs/figures_src/<section>/<name>.tex`` and share the style
``docs/figures_src/memdiver-figures.sty``. Each source is compiled with
pdflatex in a temporary directory and converted to
``docs/_static/figures/<section>/<name>.svg`` with ``dvisvgm --pdf
--no-fonts`` (glyphs become paths, so browsers need no fonts), falling back to
``pdftocairo -svg``. The SVGs are committed, so the Sphinx build (and CI) needs
no LaTeX at all.

Usage:
    python scripts/build_doc_figures.py                 # rebuild every figure
    python scripts/build_doc_figures.py positional_vs_block   # rebuild one
    python scripts/build_doc_figures.py --check         # no LaTeX needed

``--check`` fails when a source has no SVG, an SVG has no source, or an SVG is
not referenced from any ``docs/**/*.md`` page.

Stdlib only.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
SOURCE_ROOT = DOCS_DIR / "figures_src"
OUTPUT_ROOT = DOCS_DIR / "_static" / "figures"
SECTIONS = ("heap", "architecture", "overview", "algorithms", "formats", "image", "vol3", "oracle",
            "keyfinders", "guide")

_DVISVGM_COMMENT = re.compile(r"<!--.*?-->\s*", re.DOTALL)


# ---------------------------------------------------------------- discovery


def source_files(sections: tuple[str, ...] = SECTIONS) -> list[Path]:
    """Every figure source, sorted."""
    return sorted(p for s in sections for p in (SOURCE_ROOT / s).glob("*.tex"))


def svg_files(sections: tuple[str, ...] = SECTIONS) -> list[Path]:
    """Every rendered figure, sorted."""
    return sorted(p for s in sections for p in (OUTPUT_ROOT / s).glob("*.svg"))


def svg_path_for(source: Path) -> Path:
    """Map ``figures_src/<section>/<name>.tex`` to its committed SVG."""
    return OUTPUT_ROOT / source.parent.name / f"{source.stem}.svg"


def source_path_for(svg: Path) -> Path:
    """Map ``_static/figures/<section>/<name>.svg`` back to its source."""
    return SOURCE_ROOT / svg.parent.name / f"{svg.stem}.tex"


# -------------------------------------------------------------------- check


def _docs_markdown_text() -> str:
    pages = (p for p in DOCS_DIR.rglob("*.md") if "_build" not in p.parts)
    return "\n".join(p.read_text(encoding="utf-8") for p in pages)


def check_figures(sections: tuple[str, ...] = SECTIONS) -> list[str]:
    """Return a list of problems (empty when sources, SVGs and pages agree)."""
    problems = []
    for source in source_files(sections):
        if not svg_path_for(source).is_file():
            problems.append(
                f"missing SVG for {source.relative_to(REPO_ROOT)}"
                f" (run scripts/build_doc_figures.py {source.stem})"
            )
    markdown = _docs_markdown_text()
    for svg in svg_files(sections):
        if not source_path_for(svg).is_file():
            problems.append(f"orphan SVG without source: {svg.relative_to(REPO_ROOT)}")
        reference = f"figures/{svg.parent.name}/{svg.name}"
        if reference not in markdown:
            problems.append(f"SVG not referenced from any docs page: {reference}")
    return problems


# -------------------------------------------------------------------- build


def _run(command: list[str], cwd: Path, env: dict[str, str] | None = None) -> bool:
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        tail = (result.stdout + result.stderr).strip().splitlines()[-15:]
        print(f"  {command[0]} failed:\n    " + "\n    ".join(tail), file=sys.stderr)
    return result.returncode == 0


def compile_pdf(source: Path, workdir: Path) -> Path:
    """Compile one standalone .tex to PDF inside *workdir*."""
    env = dict(os.environ, TEXINPUTS=f"{SOURCE_ROOT}{os.pathsep}")
    command = [
        "pdflatex",
        "-interaction=nonstopmode",
        "-halt-on-error",
        f"-output-directory={workdir}",
        str(source),
    ]
    if not _run(command, cwd=source.parent, env=env):
        raise RuntimeError(f"pdflatex failed for {source.name}")
    return workdir / f"{source.stem}.pdf"


def pdf_to_svg(pdf: Path, svg: Path) -> None:
    """Convert with dvisvgm (glyphs as paths); fall back to pdftocairo."""
    dvisvgm = ["dvisvgm", "--pdf", "--no-fonts", "--exact-bbox", f"--output={svg}", str(pdf)]
    if shutil.which("dvisvgm") and _run(dvisvgm, cwd=pdf.parent) and svg.is_file():
        return
    print("  dvisvgm unavailable or failed; using pdftocairo", file=sys.stderr)
    if not _run(["pdftocairo", "-svg", str(pdf), str(svg)], cwd=pdf.parent):
        raise RuntimeError(f"PDF to SVG conversion failed for {pdf.name}")


def normalise_svg(svg: Path) -> None:
    """Drop generator comments (version strings) so rebuilds diff cleanly."""
    text = svg.read_text(encoding="utf-8")
    svg.write_text(_DVISVGM_COMMENT.sub("", text), encoding="utf-8")


def build_figure(source: Path) -> Path:
    """Render one source to its committed SVG and return the SVG path."""
    target = svg_path_for(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        pdf = compile_pdf(source, workdir)
        rendered = workdir / target.name
        pdf_to_svg(pdf, rendered)
        normalise_svg(rendered)
        shutil.copyfile(rendered, target)
    return target


def select_sources(names: list[str]) -> list[Path]:
    """All sources, or those whose stem is in *names* (error on unknown)."""
    sources = source_files()
    if not names:
        return sources
    by_name = {s.stem: s for s in sources}
    unknown = sorted(set(names) - set(by_name))
    if unknown:
        raise SystemExit(
            f"unknown figure(s): {', '.join(unknown)}; known: {', '.join(sorted(by_name))}"
        )
    return [by_name[n] for n in names]


# ---------------------------------------------------------------------- cli


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="*", help="figure names (default: all)")
    parser.add_argument(
        "--check", action="store_true", help="verify sources/SVGs/references; needs no LaTeX"
    )
    args = parser.parse_args(argv)
    if args.check:
        problems = check_figures()
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        print(f"{len(svg_files())} figure(s), {len(problems)} problem(s)")
        return 1 if problems else 0
    for source in select_sources(args.names):
        print(f"building {source.relative_to(REPO_ROOT)}")
        print(f"  -> {build_figure(source).relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
