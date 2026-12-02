# Key-presence heatmap

:::{admonition} Available in
:class: warning
**Marimo sandbox only** — launch with `memdiver marimo` and navigate to the "Key Presence Heatmap" cell.
:::

Each row shows a library. Each column shows a secret type. A check mark
means that at least one hit of that type appears in the library report.
Use the table to compare recovered secret types across libraries. The
table gives presence for the report as a whole, so use the individual
findings to check the capture phase.

The Marimo view is implemented in `ui/views/heatmap.py`.
