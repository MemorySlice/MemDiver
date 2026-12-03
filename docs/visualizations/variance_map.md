# Cross-run variance map

:::{admonition} Available in
:class: tip
**SPA** (bottom tab `variance`, exploration mode) · **Marimo** (Research Mode → Dataset → Research views)
:::

Select a hit or a neighborhood overlay in the hex viewer. Open the `variance`
tab to see how much the bytes change across dumps. The horizontal axis shows
byte offsets within the selected neighborhood. The vertical axis shows the
variance at each offset on a logarithmic scale.

For example, an object can have a constant length, a pointer that changes
address, and a session value that changes between runs. Check the surrounding
bytes before you draw a conclusion from a peak. See the example in
[Sibling Processes](../vol3/SIBLINGS.md#alignment) for why corresponding fields
must line up before you compare their values.

The chart lines at `200` and `3000` mark reference levels for the variance
classes. The classes are clues for inspection. The [pipeline variance
floor](../user_guide/auto_floor.md) is a separate setting that filters bytes
during search reduction.
For whole-dump classes, use the [consensus view](consensus.md) and its
[hex overlay](consensus.md#hex-overlay).


Select Cross-run variance map after running dataset analysis. Choose a library and file offset with at least two raw captures from the selected phase.
