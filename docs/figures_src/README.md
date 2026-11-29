# Documentation figure sources

TikZ sources for the figures in the docs. Sphinx does not read this folder
(it is in `exclude_patterns` in `docs/conf.py`); the rendered SVGs are
committed under `docs/_static/figures/<section>/`, so the docs build needs no LaTeX.

## Add or change a figure

1. Create `docs/figures_src/<section>/<name>.tex` (copy `heap/positional_vs_block.tex`).
   Start it with `\documentclass[tikz,border=6pt]{standalone}` and
   `\usepackage{memdiver-figures}`; use the styles and macros documented at the
   top of `memdiver-figures.sty`.
2. Render it (needs pdflatex plus dvisvgm with Ghostscript, or pdftocairo):

   ```bash
   python scripts/build_doc_figures.py <name>   # or no name: rebuild all
   ```

3. Reference `docs/_static/figures/<section>/<name>.svg` from a page with a
   MyST `{figure}` directive that has `:alt:` text, and commit both files.
4. `python scripts/build_doc_figures.py --check` (no LaTeX needed; also run by
   `tests/test_doc_figures.py`) fails if a source has no SVG, an SVG has no
   source, or an SVG is not referenced from any page.

New sections need their name added to `SECTIONS` in the script.
