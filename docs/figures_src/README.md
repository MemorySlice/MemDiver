# Documentation figure sources

TikZ sources for the figures in the docs. Sphinx does not read this folder
(it is in `exclude_patterns` in `docs/conf.py`). The rendered SVGs are
committed under `docs/_static/figures/<section>/`, so the docs build needs no LaTeX.

## Add or change a figure

1. Create `docs/figures_src/<section>/<name>.tex` (copy `heap/positional_vs_block.tex`).
   Start it with `\documentclass[tikz,border=6pt]{standalone}` and
   `\usepackage{memdiver-figures}`. Use the styles and macros documented at the
   top of `memdiver-figures.sty`.
2. Render it (needs pdflatex plus dvisvgm with Ghostscript, or pdftocairo):

   ```bash
   python scripts/build_doc_figures.py <name>   # or no name: rebuild all
   ```

3. Reference `docs/_static/figures/<section>/<name>.svg` from a page with a
   MyST `{figure}` directive that has `:alt:` text, and commit both files.
4. Run `python scripts/build_doc_figures.py --check`. It needs no LaTeX, and
   `tests/test_doc_figures.py` also runs it. It fails if a source has no SVG, an
   SVG has no source, or an SVG is not referenced from any page.

New sections need their name added to `SECTIONS` in the script.

## Visual language: one meaning, one style

Every figure uses the shared styles of `memdiver-figures.sty` for the meaning
they are named after, and for nothing else. Never pick a style for its colour.
For plain emphasis, use `md highlight`. Each legend entry must name the style
the figure actually draws.

| Style | Look | Means (only this) |
|---|---|---|
| `md dumpA` / `md dumpB` / `md dumpC` | blue / orange / purple row tint | dump 0 (reference) / dump 1 / dump 2 |
| `md invariant` | grey | variance 0 |
| `md structural` | blue | structural field or bits |
| `md pointer` | purple, purple border | a pointer word |
| `md key` | vermillion, vermillion border | key bytes / key candidate (varies per run) |
| `md meta` | yellow | allocator- or runtime-specific: a header, metadata |
| `md user` | sky | allocator user data (a live block) |
| `md freed` | grey dots | freed or unused bytes (free slot, padding) |
| `md freed key` | dots, vermillion border | a freed slot holding a key copy |
| `md kept` | green, green border | kept by the reduction (the only green fill) |
| `md dropped` | vermillion hatch | dropped by the reduction |
| `md paired` | double border | pairing status: paired |
| `md ambiguous` | dotted border | pairing status: ambiguous |
| `md missing` | dashed grey border | pairing status: missing, never compared |
| `md highlight` | heavy black border | neutral emphasis (the label says why) |
| `md good link` / `md bad link` | green line / dashed vermillion line | the right match or route / the wrong comparison |
| `md band` + `md band label` | pale grey band, bold title | one layer or one phase of an architecture or pipeline figure |
| `md artifact` | white box, folded corner | a file written to disk (`candidates.json`, `heap_roles.npz`, ...) |
| `md external` | stadium shape, italic | outside MemDiver: another tool, a user input, Volatility 3 |
| `md decision` | diamond | a branch the code takes |
| `md step` | black numbered badge | step number that matches the numbered prose under the figure |
| `md edge label` | small monospace on white | what flows along an arrow |

The pairing styles and `md highlight` are borders only, so they combine with a
content fill, for example `md key, md paired` or `md user, md highlight`. Box tints in
flow and structure diagrams follow the same table. A light yellow box is
allocator- or runtime-specific, a sky box is live data, and a vermillion box is
a key. Any other box stays white.
Words are never hyphenated (`\hyphenpenalty=10000` in the style): widen a node
instead.
