# ui/

Legacy Python-side UI layer.

- `memdiver marimo` starts the Marimo sandbox defined in `run.py`. It renders views for inspecting a dump or dataset, including the key-presence heatmap. See [Visualization views](../visualizations/index.md) for availability.

`ui/mode.py` defines `ModeManager`, whose `TESTING_VIEWS` and `RESEARCH_VIEWS` lists (returned by `available_views()`) decide which views the sandbox shows in each mode. The view implementations live in `ui/views/`.

## When to prefer Marimo

- Prototyping new analysis math (reactive cells, inline plotly).
- Ad-hoc dump inspection where writing TypeScript + React would be overkill.
- Reproducing standard analysis views from raw dumps.

## When to prefer the React SPA

- Routine investigation workflows with the wizard + dockable workspace.
- Anything driving the Phase-25 pipeline (oracle upload, brute-force, n-sweep).
- Collaboration — session-sharing, bookmarks, screenshot-ready visuals.
