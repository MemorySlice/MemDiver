"""Run the MemDiver Marimo workspace.

Start it with ``marimo run run.py``. Use the setup wizard to select
input, ground truth, and analysis mode. The workspace then shows
the views for that input. Sessions can be saved and restored.
"""

import marimo

__generated_with = "0.20.1"
app = marimo.App(width="full", app_title="MemDiver")


@app.cell
def boot():
    """Load the application state and set up the wizard and workspace controls."""
    import marimo as mo
    import os
    import sys
    from pathlib import Path

    memdiver_root = Path(__file__).parent
    if str(memdiver_root) not in sys.path:
        sys.path.insert(0, str(memdiver_root))

    from memdiver.core.log import setup_logging
    config_path = memdiver_root / "config.json"
    logger = setup_logging(config_path=config_path)
    logger.info("MemDiver starting from run.py")

    from memdiver.ui.state import AppState
    from memdiver.ui.mode import ModeManager
    from memdiver.core.discovery import RunDiscovery

    state = AppState(config_path=config_path)
    # Allow ASGI mount to pass dataset context via environment
    env_root = os.environ.get("MEMDIVER_DATASET_ROOT")
    if env_root:
        state.dataset_root = env_root
    mode_mgr = ModeManager(initial_mode=state.mode)

    # ProjectDB (optional)
    from memdiver.app.composition import resolve_project_db
    project_db = resolve_project_db()

    # Wizard sentinel: False = show wizard, True = show workspace
    get_wizard_done, set_wizard_done = mo.state(False)
    return (
        Path,
        RunDiscovery,
        get_wizard_done,
        logger,
        mo,
        mode_mgr,
        project_db,
        set_wizard_done,
        state,
    )


@app.cell
def wizard_header(get_wizard_done, mo):
    """Render the setup wizard header before launch."""
    mo.stop(get_wizard_done())
    from memdiver.ui.components.header import render_header as _render_wizard_header
    wiz_header = _render_wizard_header(mo)
    return (wiz_header,)


@app.cell
def wizard_session_load(Path, get_wizard_done, mo):
    """Show a file picker for restoring a saved session."""
    mo.stop(get_wizard_done())
    session_load_browser = mo.ui.file_browser(
        initial_path=str(Path.home()),
        selection_mode="file",
        multiple=False,
        label="Load a saved session (.memdiver)",
    )
    return (session_load_browser,)


@app.cell
def wizard_step1(get_wizard_done, mo):
    """Select a single dump, run directory, or research dataset."""
    mo.stop(get_wizard_done())
    input_type_radio = mo.ui.radio(
        options={
            "Single File (.dump / .msl)": "single_file",
            "Run Directory (dumps from one process)": "run_directory",
            "Research Dataset (multi-library protocol tree)": "dataset",
        },
        label="What are you analyzing?",
    )
    return (input_type_radio,)


@app.cell
def wizard_step2(Path, get_wizard_done, input_type_radio, mo, state):
    """Show the file or directory picker for the selected input type."""
    mo.stop(get_wizard_done())
    if not input_type_radio.value:
        data_picker = None
    else:
        itype = input_type_radio.value
        if itype == "single_file":
            data_picker = mo.ui.file_browser(
                initial_path=str(Path.home()),
                selection_mode="file", multiple=False,
                label="Select dump file (.dump or .msl)",
            )
        else:
            _init = state.dataset_root or str(Path.home())
            data_picker = mo.ui.file_browser(
                initial_path=_init,
                selection_mode="directory", multiple=False,
                label="Select directory",
            )
    return (data_picker,)


@app.cell
def wizard_step3(Path, data_picker, get_wizard_done, mo):
    """Show ground-truth options and hints for the selected input."""
    mo.stop(get_wizard_done())
    if data_picker is None or not data_picker.value:
        gt_hints_md = gt_keylog_input = gt_radio = gt_template_dd = None
    else:

        _path = Path(data_picker.value[0].path) if data_picker.value else None
        auto_hints = []
        if _path and _path.suffix == ".msl":
            auto_hints.append("MSL key hints detected in file")
        if _path:
            _parent = _path if _path.is_dir() else _path.parent
            if (_parent / "keylog.csv").exists():
                auto_hints.append("keylog.csv found nearby")

        gt_radio = mo.ui.radio(
            options={
                "Auto-detect (recommended)": "auto",
                "Specify keylog file": "keylog",
                "Skip ground truth": "none",
            },
            value="Auto-detect (recommended)",
            label="Ground truth",
        )
        from memdiver.core.keylog_templates import list_template_names
        gt_template_dd = mo.ui.dropdown(
            options=list_template_names(), value="Auto-detect",
            label="Keylog Template",
        )
        gt_keylog_input = mo.ui.text(
            value="keylog.csv", label="Keylog Filename (optional)",
            placeholder="Leave empty to skip",
        )
        gt_hints_md = mo.md("\n".join(f"- {h}" for h in auto_hints)) if auto_hints else None
    return gt_hints_md, gt_keylog_input, gt_radio, gt_template_dd


@app.cell
def wizard_step4(data_picker, get_wizard_done, mo):
    """Select testing or research mode."""
    mo.stop(get_wizard_done())
    if data_picker is None or not data_picker.value:
        mode_radio = None
    else:
        mode_radio = mo.ui.radio(
            options={
                "Testing -- validate known patterns against dumps": "testing",
                "Research -- discover unknown key patterns (full suite)": "research",
            },
            value="Testing -- validate known patterns against dumps",
            label="Analysis mode",
        )
    return (mode_radio,)


@app.cell
def wizard_launch(data_picker, get_wizard_done, mo, mode_radio):
    """Show the launch button once the input and mode are selected."""
    mo.stop(get_wizard_done())
    if mode_radio is None or not mode_radio.value:
        launch_btn = None
    else:
        launch_btn = mo.ui.button(
            label="Launch Analysis", kind="success",
            value=0, on_click=lambda v: v + 1,
        )
    return (launch_btn,)


@app.cell
def wizard_finalize(
    Path,
    data_picker,
    gt_keylog_input,
    gt_radio,
    gt_template_dd,
    input_type_radio,
    launch_btn,
    logger,
    mo,
    mode_mgr,
    mode_radio,
    session_load_browser,
    set_wizard_done,
    state,
):
    """Restore a saved workspace or apply the wizard settings."""
    # Check for session load first
    _session_loaded = False
    if session_load_browser.value:
        try:
            from memdiver.engine.session_store import SessionStore as _SL, restore_state as _restore
            _sf = Path(session_load_browser.value[0].path)
            _loaded_snap = _SL.load(_sf)
            _restore(state, _loaded_snap, mode_mgr)
            logger.info("Session loaded from %s", _sf)
            set_wizard_done(True)
            _session_loaded = True
        except Exception as e:
            logger.warning("Session load failed: %s", e)

    if not _session_loaded:
        mo.stop(launch_btn is None or launch_btn.value == 0)
        _path = Path(data_picker.value[0].path)
        state.input_mode = input_type_radio.value
        state.input_path = str(_path)
        if input_type_radio.value == "dataset":
            state.dataset_root = str(_path)
        elif input_type_radio.value == "single_file":
            state.single_file_path = str(_path)
            state.single_file_format = "msl" if _path.suffix == ".msl" else "raw"
        state.ground_truth_mode = gt_radio.value
        state.template_name = gt_template_dd.value
        state.keylog_filename = gt_keylog_input.value or ""
        state.mode = mode_radio.value
        mode_mgr.mode = mode_radio.value
        logger.info("Wizard complete: mode=%s, input=%s", state.input_mode, state.input_path)
        set_wizard_done(True)
    return


@app.cell
def wizard_layout(
    data_picker,
    get_wizard_done,
    gt_hints_md,
    gt_keylog_input,
    gt_radio,
    gt_template_dd,
    input_type_radio,
    launch_btn,
    mo,
    mode_radio,
    session_load_browser,
    wiz_header,
):
    """Show the wizard controls available at the current step."""
    mo.stop(get_wizard_done())

    steps = [wiz_header, mo.md("---")]
    # Session load
    steps.append(mo.accordion({"Load Saved Session": session_load_browser}))
    steps.append(mo.md("---"))
    # Step 1
    steps.append(mo.md("### Step 1: Input Type"))
    steps.append(input_type_radio)
    # Step 2 (conditional)
    if input_type_radio.value:
        steps.append(mo.md("### Step 2: Select Data"))
        steps.append(data_picker)
    # Step 3 (conditional)
    if data_picker is not None and data_picker.value:
        steps.append(mo.md("### Step 3: Ground Truth (optional)"))
        if gt_hints_md:
            steps.append(gt_hints_md)
        steps.append(gt_radio)
        if gt_radio.value == "keylog":
            steps.append(mo.hstack([gt_keylog_input, gt_template_dd], gap=1))
    # Step 4 + launch (conditional)
    if data_picker is not None and data_picker.value:
        steps.append(mo.md("### Step 4: Analysis Mode"))
        steps.append(mode_radio)
        steps.append(mo.md("---"))
        steps.append(launch_btn)

    mo.vstack(steps)
    return


@app.cell
def workspace_toolbar(get_wizard_done, mo, mode_mgr):
    """Build the workspace header and mode, reset, and save controls."""
    from types import SimpleNamespace as _ToolbarOptions
    mo.stop(not get_wizard_done())
    from memdiver.ui.components.header import render_header as _render_workspace_header
    ws_header = _render_workspace_header(mo)
    mode_toggle = mo.ui.switch(value=mode_mgr.is_research, label="Research Mode")
    new_btn = mo.ui.button(label="New Analysis", value=0, on_click=lambda v: v + 1)
    save_btn = mo.ui.button(label="Save Session File", value=0, on_click=lambda v: v + 1)
    ws_toolbar = _ToolbarOptions(
        header=ws_header, mode_toggle=mode_toggle,
        new_btn=new_btn, save_btn=save_btn,
    )
    return ws_toolbar, mode_toggle, new_btn, save_btn


@app.cell
def handle_mode_toggle(get_wizard_done, mode_mgr, state, mode_toggle):
    """Apply the workspace mode switch to the mode manager and saved state."""
    if not get_wizard_done():
        ws_mode_state = mode_mgr.mode
    else:
        from memdiver.core.constants import RESEARCH, TESTING
        mode_mgr.mode = RESEARCH if mode_toggle.value else TESTING
        state.mode = mode_mgr.mode
        ws_mode_state = mode_mgr.mode
    return (ws_mode_state,)


@app.cell
def handle_new_analysis(get_wizard_done, set_wizard_done, state, new_btn):
    """Reset analysis state and show the setup wizard."""
    if get_wizard_done() and new_btn.value > 0:
        state.reset_analysis()
        set_wizard_done(False)
    return


@app.cell
def handle_save_session(get_wizard_done, logger, mo, state, save_btn):
    """Save a workspace snapshot and display its result."""
    save_toast = None
    if get_wizard_done() and save_btn.value > 0:
        try:
            from memdiver.engine.session_store import SessionStore as _SS, snapshot_from_state as _snap_from
            _snap = _snap_from(state)
            _snap.session_name = f"{state.protocol_name}_{state.protocol_version}"
            path = _SS.save(_snap, _SS.auto_save_path(_snap.session_name))
            save_toast = mo.callout(
                mo.md(f"Session saved: `{path.name}`"), kind="success",
            )
            logger.info("Session saved to %s", path)
        except Exception as e:
            save_toast = mo.callout(mo.md(f"Save failed: {e}"), kind="danger")
    return (save_toast,)


@app.cell
def import_tool(Path, get_wizard_done, mo):
    """Show the controls for importing a capture into Memory Slice."""
    mo.stop(not get_wizard_done())
    from memdiver.ui.controls.import_panel import create_import_controls
    import_widgets = create_import_controls(mo, str(Path.home()))
    return (import_widgets,)


@app.cell
def import_preview_tool(Path, get_wizard_done, import_widgets, logger, mo):
    """Show the region preview for the selected import source."""
    mo.stop(not get_wizard_done())
    from memdiver.ui.controls.import_panel import load_preview, render_preview
    from memdiver.ui.locales import _
    import_preview_el = None
    if import_widgets.file_browser.value:
        _src = Path(import_widgets.file_browser.value[0].path)
        try:
            import_preview_el = render_preview(
                mo, load_preview(_src), import_widgets.categories.value,
                import_widgets.materialize,
            )
        except Exception as e:
            logger.warning("Import preview failed for %s: %s", _src, e)
            import_preview_el = mo.callout(
                mo.md(_("Preview unavailable: {error}").format(error=e)),
                kind="warn",
            )
    return (import_preview_el,)


@app.cell
def run_import_tool(Path, get_wizard_done, import_widgets, logger, mo):
    """Import the selected regions and report the output or any error."""
    mo.stop(not get_wizard_done())
    from memdiver.ui.controls.import_panel import (
        output_path_for, result_markdown, selection_spec,
    )
    from memdiver.ui.locales import _ as _translate_import
    import_result_el = None
    if import_widgets.btn.value > 0 and import_widgets.file_browser.value:
        # Single-source: route through the shared app/ producer (same
        # msl.importer under the hood) instead of importing the core function
        # directly, so every surface converges on one import path.
        from memdiver.app.composition import build_tool_session
        from memdiver.app.tools import import_dump as _import_to_msl
        raw = Path(import_widgets.file_browser.value[0].path)
        out = output_path_for(raw)
        try:
            _selection = selection_spec(import_widgets.categories.value)
            with mo.status.spinner(title=_translate_import("Importing to MSL...")):
                res = _import_to_msl(
                    build_tool_session(), str(raw), str(out),
                    selection=_selection,
                    materialize=bool(import_widgets.materialize.value),
                )
            import_result_el = mo.callout(
                mo.md(result_markdown(res, raw, out)),
                kind="warn" if res.get("warnings") else "success",
            )
            logger.info("Imported %s -> %s", raw, out)
        except Exception as e:
            import_result_el = mo.callout(
                mo.md(_translate_import("Import failed: {error}").format(error=e)),
                kind="danger",
            )
    return (import_result_el,)


@app.cell
def dataset_scan(Path, get_wizard_done, logger, mo, state):
    """Scan the configured dataset when dataset mode is active."""
    mo.stop(not get_wizard_done())
    dataset_info = None
    if state.input_mode == "dataset" and state.dataset_root:
        # NOTE(single-source, by design — do NOT route through app/ producers): app.tools.scan_dataset returns a serialized dict,
        # but the DatasetInfo OBJECT produced here is stored on state and read as
        # an object (attributes: .tls_versions/.libraries/.total_runs) by the
        # selector cells, the sidebar, and dataset_run_analysis. Routing through
        # the producer would break every object-attribute consumer downstream.
        from memdiver.app.composition import build_dataset_scanner
        with mo.status.spinner(title="Scanning dataset..."):
            scanner = build_dataset_scanner(
                Path(state.dataset_root),
                keylog_filename=state.keylog_filename,
            )
            dataset_info = scanner.fast_scan()
        state.dataset_info = dataset_info
        logger.info("Scanned: %d versions, %d runs",
                     len(dataset_info.tls_versions), dataset_info.total_runs)
    return (dataset_info,)


@app.cell
def dataset_protocol(dataset_info, get_wizard_done, mo, state):
    mo.stop(not get_wizard_done())
    from memdiver.ui.controls.selector_panel import create_protocol_dropdown

    ds_proto_dd = create_protocol_dropdown(mo, dataset_info, selected=state.protocol_name)
    return (ds_proto_dd,)


@app.cell
def dataset_version(dataset_info, ds_proto_dd, mo, state):
    from memdiver.ui.controls.selector_panel import create_selector_controls

    (ds_tls_dd,) = create_selector_controls(
        mo, dataset_info, protocol_name=ds_proto_dd.value, selected=state.protocol_version,
    )
    return (ds_tls_dd,)


@app.cell
def dataset_scenario(dataset_info, ds_tls_dd, mo, state):
    from memdiver.ui.controls.selector_panel import create_scenario_dropdown

    ds_scenario_dd = create_scenario_dropdown(
        mo, dataset_info, ds_tls_dd.value, selected=state.scenario,
    )
    return (ds_scenario_dd,)


@app.cell
def dataset_libraries(dataset_info, ds_scenario_dd, ds_tls_dd, mo, state):
    from memdiver.ui.controls.selector_panel import create_library_controls

    ds_lib_select, _phase, ds_normalize_cb, ds_max_runs = create_library_controls(
        mo, dataset_info, ds_tls_dd.value, ds_scenario_dd.value,
        selected_libraries=state.selected_libraries, normalize=state.normalize_phases,
        run_limit=state.max_runs,
    )
    return ds_lib_select, ds_max_runs, ds_normalize_cb


@app.cell
def dataset_selectors(dataset_info, ds_lib_select, ds_max_runs, ds_normalize_cb,
                      ds_proto_dd, ds_scenario_dd, ds_tls_dd, mo, state):
    from types import SimpleNamespace as _DatasetOptions
    from memdiver.ui.controls.selector_panel import resolve_phases

    _phases = resolve_phases(
        dataset_info, ds_tls_dd.value, ds_scenario_dd.value, ds_lib_select.value,
        normalize=ds_normalize_cb.value,
    ) if dataset_info is not None else []
    ds_phase_dd = mo.ui.dropdown(
        options=_phases or ["pre_abort"],
        value=state.selected_phase if state.selected_phase in _phases else (_phases or ["pre_abort"])[0],
        label="Phase",
    )
    ds_widgets = _DatasetOptions(
        proto_dd=ds_proto_dd, tls_dd=ds_tls_dd, scenario_dd=ds_scenario_dd,
        lib_select=ds_lib_select, phase_dd=ds_phase_dd,
        normalize_cb=ds_normalize_cb, max_runs=ds_max_runs,
    )
    return (ds_widgets,)


@app.cell
def dataset_analysis_controls(get_wizard_done, mo, mode_mgr, state):
    """Build the algorithm and run controls for dataset analysis."""
    mo.stop(not get_wizard_done())
    from types import SimpleNamespace as _AnalysisOptions
    from memdiver.ui.controls.analysis_panel import create_analysis_controls as _create_ac
    ds_algo_dd, ds_run_btn, _toggle = _create_ac(mo, mode_mgr)
    ds_controls = _AnalysisOptions(algo_dd=ds_algo_dd, run_btn=ds_run_btn)
    return ds_controls, ds_run_btn


@app.cell
async def dataset_run_analysis(
    ds_controls,
    ds_run_btn,
    ds_widgets,
    get_wizard_done,
    logger,
    mo,
    mode_mgr,
    project_db,
    state,
):
    """Analyze the selected libraries and save the workspace after completion."""
    import asyncio
    mo.stop(not get_wizard_done())
    ds_result = None
    if state.input_mode == "dataset" and ds_run_btn.value > 0 and ds_widgets.lib_select.value:
        state.protocol_version = ds_widgets.tls_dd.value
        state.protocol_name = ds_widgets.proto_dd.value
        state.scenario = ds_widgets.scenario_dd.value
        state.selected_libraries = list(ds_widgets.lib_select.value)
        state.selected_phase = ds_widgets.phase_dd.value
        state.normalize_phases = ds_widgets.normalize_cb.value
        state.max_runs = ds_widgets.max_runs.value
        state.algorithm = ds_controls.algo_dd.value

        # NOTE(single-source, by design — do NOT route through app/ producers): the app/ pipeline producers (search_reduce /
        # brute_force / n_sweep) are single-DUMP stages returning serialized
        # payloads. This cell runs multi-LIBRARY dataset analysis via
        # AnalysisPipeline.analyze_library and builds an AnalysisResult of
        # report OBJECTS that dataset_views consumes by attribute
        # (.hits/.library/.metadata/.num_runs). No producer mirrors that
        # object-returning multi-library shape, so it stays on the engine.
        from memdiver.app.composition import build_analysis_pipeline
        from memdiver.core.keylog_templates import get_template
        from memdiver.engine.results import AnalysisResult

        template = get_template(state.template_name)
        pipeline = build_analysis_pipeline(project_db=project_db)
        ds_result = AnalysisResult()
        _n = len(state.selected_libraries)
        with mo.status.spinner(title=f"Analyzing {_n} libraries..."):
            for lib_name in state.selected_libraries:
                _ld = state.build_lib_dir(lib_name)
                await asyncio.sleep(0)
                report = pipeline.analyze_library(
                    _ld, phase=state.selected_phase,
                    protocol_version=state.protocol_version,
                    keylog_filename=state.keylog_filename,
                    max_runs=state.max_runs,
                    expand_keys=mode_mgr.should_expand_keys(),
                    template=template, normalize=state.normalize_phases,
                )
                ds_result.libraries.append(report)
        state.analysis_result = ds_result
        state.library_reports = {r.library: r for r in ds_result.libraries}
        logger.info("Analysis: %d libs, %d hits", len(ds_result.libraries), ds_result.total_hits)

        # Auto-save session after analysis
        try:
            from memdiver.engine.session_store import SessionStore as _SS2, snapshot_from_state as _snap_from2
            _snap2 = _snap_from2(state)
            _snap2.session_name = f"{state.protocol_name}_{state.protocol_version}_auto"
            _SS2.save(_snap2, _SS2.auto_save_path(_snap2.session_name))
            logger.info("Auto-saved session after analysis")
        except Exception:
            pass
    return (ds_result,)


@app.cell
def dataset_views(
    RunDiscovery,
    ds_result,
    get_wizard_done,
    mo,
    mode_mgr,
    state,
):
    """Show dataset findings and the views available for the current mode."""
    mo.stop(not get_wizard_done())
    ds_view_sections = {}
    if ds_result and ds_result.libraries:
        # Results summary
        from memdiver.ui.controls.analysis_panel import render_results_summary
        ds_view_sections["Results Summary"] = render_results_summary(mo, ds_result)

        # Heatmap
        from memdiver.ui.views.heatmap import render_heatmap, build_presence_data
        reports = ds_result.libraries
        all_types = sorted(set(h.secret_type for r in reports for h in r.hits))
        if all_types:
            presence = build_presence_data(reports, all_types)
            libraries = [r.library for r in reports]
            ds_view_sections["Key Presence Heatmap"] = render_heatmap(
                mo, libraries, all_types, presence, state.protocol_version,
            )

        # Load first library dump once, reuse for hex + entropy
        first_data = None
        first_rpt = None
        for rpt in reports:
            if rpt.hits:
                _ld = state.build_lib_dir(rpt.library)
                _runs = RunDiscovery.discover_library_runs(_ld, max_runs=1)
                if _runs:
                    dump = _runs[0].get_dump_for_phase(state.selected_phase)
                    if dump:
                        first_data = dump.path.read_bytes()
                        first_rpt = rpt
                        break

        if first_data and first_rpt:
            hit = first_rpt.hits[0]
            start = max(0, hit.offset - 256)
            end = min(len(first_data), hit.offset + hit.length + 256)
            from memdiver.ui.views.hex_viewer import render_hex_viewer, render_hit_details
            ds_view_sections["Hex Viewer"] = mo.vstack([
                render_hex_viewer(
                    mo, first_data[start:end], start_offset=start,
                    title=f"Hex: {first_rpt.library} @ {state.selected_phase}",
                ),
                render_hit_details(mo, first_rpt.hits, first_data),
            ])

        # Reuse the pipeline's recorded counts. The entropy renderer takes
        # the full profile, while the inspect API returns sampled points.
        if mode_mgr.is_research:
            from memdiver.ui.views.consensus_view import render_consensus_counts
            for rpt_c in reports:
                counts = rpt_c.metadata.get("consensus", {})
                if counts:
                    ds_view_sections["Consensus Matrix"] = render_consensus_counts(
                        mo, counts, rpt_c.num_runs, title=f"Consensus: {rpt_c.library}",
                    )
                    break

            if first_data and first_rpt:
                from memdiver.core.entropy import compute_entropy_profile
                from memdiver.ui.views.entropy_chart import render_entropy_chart
                profile = compute_entropy_profile(first_data, window=32, step=16)
                key_regions = [(h.offset, h.offset + h.length, h.secret_type)
                               for h in first_rpt.hits[:5]]
                ds_view_sections["Entropy Profile"] = render_entropy_chart(
                    mo, profile, key_offsets=key_regions,
                    title=f"Entropy: {first_rpt.library}",
                )
    return (ds_view_sections,)


@app.cell
def file_load(Path, get_wizard_done, logger, mo, state):
    """Open the selected dump and read its bytes for the workspace views."""
    mo.stop(not get_wizard_done())
    file_data = None
    file_source = None
    if state.input_mode == "single_file" and state.single_file_path:
        # NOTE(single-source, by design — do NOT route through app/ producers): the single-file workspace loads the dump ONCE into
        # `file_data` (bytes) + keeps the live `file_source`/reader, then reuses
        # both across every section built in _build_file_views (hex, entropy,
        # strings, structure overlays, MSL session/VAS/blocks/xref). Those
        # renderers consume in-memory bytes and rich core OBJECTS; the app/
        # producers are path-based and return serialized payloads (and would
        # re-open the file per section), so migrating here would change behavior
        # and multiply I/O. See per-section notes in _build_file_views.
        from memdiver.app.composition import open_dump
        with mo.status.spinner(title="Loading dump file..."):
            file_source = open_dump(Path(state.single_file_path))
            file_source.open()
            file_data = file_source.read_all()
        logger.info("Loaded %s: %d bytes", state.single_file_path, len(file_data))
    return file_data, file_source


@app.cell
def file_views(
    Path,
    file_data,
    file_source,
    get_wizard_done,
    mo,
    mode_mgr,
    state,
):
    """Populate the workspace sections for the loaded dump."""
    mo.stop(not get_wizard_done())
    file_view_sections = {}
    if file_data is not None:
        _build_file_views(mo, state, file_data, file_source, mode_mgr, file_view_sections, Path)
    return (file_view_sections,)


@app.cell
def _():
    def _build_file_views(mo, state, file_data, file_source, mode_mgr, file_view_sections, Path):
        """Render byte, string, structure, and Memory Slice views from the loaded source."""
        # NOTE(single-source, by design — do NOT route through app/ producers): every section here renders from the already-loaded
        # in-memory `file_data` bytes and the live `file_source`/reader. The
        # matching app/ producers are path-based + serialized:
        #   - hex render  -> read_hex_result (re-opens; returns hex_lines payload)
        #   - entropy     -> entropy_result (samples <=200 pts + rounds; the chart
        #                     wants the full (offset, entropy) profile)
        #   - strings     -> strings_result (re-opens + chunked stream; payload
        #                     field is `value`, this table uses StringMatch.text)
        #   - structure   -> identify_structure_result (returns overlay payload;
        #                     this builds the overlay table from StructureOverlay
        #                     OBJECTS with .valid/.display/.field_name)
        #   - MSL session/VAS/blocks/xref -> session_info_result / blocks_result
        #                     etc. return serialized payloads, but render_session_view /
        #                     render_vas_map / render_block_navigator consume the live
        #                     reader + report OBJECTS.
        # Routing any of these through a producer would change the rendered output
        # and/or re-read the file per section, so they stay on core for now.
        # Hex viewer
        from memdiver.ui.views.hex_viewer import render_hex_viewer as _render_file_hex
        _end = min(len(file_data), 4096)
        file_view_sections["Hex Viewer"] = _render_file_hex(
            mo, file_data[:_end], start_offset=0,
            title=f"Hex: {Path(state.single_file_path).name}",
        )

        # Entropy
        if mode_mgr.is_research:
            from memdiver.core.entropy import compute_entropy_profile
            from memdiver.ui.views.entropy_chart import render_entropy_chart
            profile = compute_entropy_profile(file_data, window=32, step=16)
            file_view_sections["Entropy Profile"] = render_entropy_chart(
                mo, profile, title=f"Entropy: {Path(state.single_file_path).name}",
            )

        # Strings
        from memdiver.core.strings import extract_strings
        from memdiver.ui.components.html_builder import table as html_table
        strings = extract_strings(file_data, min_length=6)
        if strings:
            str_rows = [[f"0x{s.offset:X}", s.text[:60]] for s in strings[:50]]
            file_view_sections["Strings"] = mo.Html(
                html_table(["Offset", "String"], str_rows,
                           col_styles={0: "font-family:monospace;"})
                + f"<div style='color:#808080; font-size:12px;'>{len(strings)} strings found</div>"
            )

        # Structure detection (works for both raw and MSL)
        try:
            from memdiver.core.structure_overlay import best_match_structure
            from memdiver.core.structure_library import get_structure_library
            lib = get_structure_library()
            match = best_match_structure(file_data, 0, lib)
            if match:
                struct_def, overlays, confidence = match
                if confidence > 0.3:
                    overlay_rows = []
                    for ov in overlays:
                        color = "#4CAF50" if ov.valid else "#F44336"
                        overlay_rows.append([
                            f"0x{ov.offset:X}", str(ov.length), ov.field_name,
                            f"<span style='color:{color};'>{ov.display}</span>",
                        ])
                    file_view_sections["Structure Detection"] = mo.vstack([
                        mo.md(f"**Detected**: {struct_def.name} "
                              f"({confidence:.0%} confidence)"),
                        mo.Html(html_table(
                            ["Offset", "Size", "Field", "Value"], overlay_rows,
                            col_styles={0: "font-family:monospace;"},
                        )),
                    ])
        except Exception:
            pass

        # MSL-specific views
        if state.single_file_format == "msl" and file_source:
            try:
                reader = file_source.get_reader()
                # Session overview
                from memdiver.msl.session_extract import extract_session_report
                from memdiver.ui.views.session_view import render_session_view
                report = extract_session_report(reader)
                file_view_sections["Session Overview"] = render_session_view(mo, report)

                # VAS map: the effective one (last wins, spec 5.8)
                vas_map = reader.effective_vas_map()
                if vas_map is not None:
                    from memdiver.ui.views.vas_view import render_vas_map, render_vas_table
                    all_vas_entries = list(vas_map.entries)
                    regions = reader.collect_regions()
                    file_view_sections["Virtual Address Space"] = mo.vstack([
                        render_vas_map(mo, all_vas_entries, regions),
                        render_vas_table(mo, all_vas_entries, regions),
                    ])

                # Block navigator
                from memdiver.ui.views.block_navigator import render_block_navigator
                file_view_sections["MSL Blocks"] = render_block_navigator(mo, reader)

                # Cross-references
                try:
                    related = reader.collect_related_dumps()
                    if related:
                        xref_rows = [
                            [f"<span style='font-family:monospace; font-size:12px;'>"
                             f"{rd.related_dump_uuid.hex()[:12]}...</span>",
                             f"PID {rd.related_pid}", str(rd.relationship)]
                            for rd in related
                        ]
                        file_view_sections["Cross-References"] = mo.Html(
                            html_table(["UUID", "PID", "Relationship"], xref_rows)
                        )
                except Exception:
                    pass
            except Exception as e:
                file_view_sections["MSL Info"] = mo.callout(
                    mo.md(f"Could not parse MSL metadata: {e}"), kind="warn",
                )

    return


@app.cell
def dir_views(Path, RunDiscovery, get_wizard_done, mo, state):
    """Show the runs, phases, and first dump for a run directory."""
    mo.stop(not get_wizard_done())
    dir_view_sections = {}
    if state.input_mode == "run_directory":
        _dir = Path(state.input_path)
        _runs = RunDiscovery.discover_library_runs(_dir, max_runs=10)
        if not _runs:
            dir_view_sections["Info"] = mo.callout(
                mo.md(f"No dump files found in `{_dir.name}`"), kind="warn",
            )
        else:
            # Show available phases
            _phases = sorted(set(d.phase for r in _runs for d in r.dumps))
            dir_view_sections["Directory Info"] = mo.md(
                f"**{len(_runs)} runs** found, **{len(_phases)} phases**: {', '.join(_phases)}"
            )
            # Show hex of first dump
            # NOTE(single-source, by design — do NOT route through app/ producers): reads the first dump's bytes directly and
            # renders them in-memory via render_hex_viewer. read_hex_result would
            # re-open the file and return a hex_lines payload the object-based hex
            # viewer here does not consume; kept on the direct read for parity.
            if _runs[0].dumps:
                _first_dump = _runs[0].dumps[0]
                _data = _first_dump.path.read_bytes()
                from memdiver.ui.views.hex_viewer import render_hex_viewer as _render_directory_hex
                dir_view_sections["Hex Viewer"] = _render_directory_hex(
                    mo, _data[:4096], start_offset=0,
                    title=f"Hex: {_first_dump.path.name}",
                )
    return (dir_view_sections,)


@app.cell
def workspace_sidebar(get_wizard_done, mo, mode_mgr, state):
    """Show the analysis mode and input summary in the sidebar."""
    mo.stop(not get_wizard_done())
    _mode_color = "#4A90D9" if mode_mgr.is_research else "#808080"
    _mode_label = "Research" if mode_mgr.is_research else "Testing"
    _items = [
        mo.md(f"**Mode**: <span style='color:{_mode_color};'>{_mode_label}</span>"),
        mo.md(f"**Input**: {state.input_mode}"),
    ]
    if state.input_path:
        from pathlib import Path as _P
        _items.append(mo.md(f"**Path**: `{_P(state.input_path).name}`"))
    if state.input_mode == "dataset" and state.dataset_info:
        _items.append(mo.md(f"**Runs**: {state.dataset_info.total_runs}"))
    mo.sidebar(mo.vstack(_items))
    return


@app.cell
def research_state(mo):
    research_results, set_research_results = mo.state({})
    research_status, set_research_status = mo.state("")
    saved_revision, set_saved_revision = mo.state(0)
    return (research_results, set_research_results, research_status,
            set_research_status, saved_revision, set_saved_revision)


@app.cell
def research_controls(ds_result, get_wizard_done, mo, state, ws_mode_state,
                      set_research_results, set_research_status):
    """Build controls against the completed dataset analysis."""
    from memdiver.ui.views import research as _research_options

    research_panel = None
    research_kind = research_library = None
    if get_wizard_done() and state.input_mode == "dataset" and ws_mode_state == "research":
        if ds_result is None or not ds_result.libraries:
            research_panel = mo.md("Run dataset analysis to enable the research views.")
        else:
            research_library = mo.ui.dropdown(state.selected_libraries, label="Library",
                                      value=state.selected_libraries[0])
            research_kind = mo.ui.dropdown(
                [_research_options.VARIANCE, _research_options.LIFECYCLE, _research_options.LIBRARIES, _research_options.DIFF],
                value=_research_options.VARIANCE, label="View",
            )
    set_research_results({})
    set_research_status("")
    return research_kind, research_library, research_panel


@app.cell
def research_render_controls(ds_result, mo, research_kind, research_library, research_panel,
                             state, set_research_results,
                             set_research_status):
    from memdiver.ui.views import research as _research_compute

    research_form = research_panel
    if research_kind is not None and research_library is not None:
        _kind, _library = research_kind, research_library
        _runs = _research_compute.discover(state, _library.value)
        from memdiver.engine.pipeline import _resolve_dump
        _run_ids = [
            str(run.run_number) for run in _runs
            if _resolve_dump(run, state.selected_phase, state.normalize_phases) is not None
        ]
        _libraries_by_secret = {}
        for _report in ds_result.libraries:
            for _hit in _report.hits:
                _libraries_by_secret.setdefault(_hit.secret_type, set()).add(_report.library)
        _secrets = sorted(
            secret for secret, libraries in _libraries_by_secret.items() if len(libraries) >= 2
        )
        _controls = {}
        if _kind.value in (_research_compute.VARIANCE, _research_compute.DIFF):
            _controls["Byte offset"] = mo.ui.number(start=0, step=1, value=0, label="File byte offset")
        if _kind.value == _research_compute.DIFF:
            _controls["First run"] = mo.ui.dropdown(_run_ids, label="First run")
            _controls["Second run"] = mo.ui.dropdown(_run_ids, label="Second run")
        if _kind.value == _research_compute.LIBRARIES:
            _controls["Secret type"] = mo.ui.dropdown(_secrets, label="Secret type")

        def _compute(_):
            _selection = {key: control.value for key, control in _controls.items()}
            _selection["Library"] = _library.value
            try:
                _result = _research_compute.compute(_kind.value, state, _selection, _runs, ds_result.libraries)
            except Exception as _exc:
                set_research_status(f"Unable to compute view: {_exc}")
            else:
                set_research_results(lambda old: {**old, _kind.value: {
                    "inputs": {**_selection, "phase": state.selected_phase,
                               "normalize": state.normalize_phases, "max_runs": state.max_runs},
                    "output": _result,
                }})
                set_research_status("")

        research_form = mo.vstack([
            _kind, _library, *_controls.values(),
            mo.md("Variance and diff use file offsets in raw dumps with comparable layouts."),
            mo.ui.button(label="Compute view", on_click=_compute),
        ])
    return (research_form,)


@app.cell
def research_saves(mo, project_db, research_results, state, set_saved_revision,
                   set_research_status):
    from memdiver.ui.views import research as _research_save

    _views = research_results()
    research_outputs = {}
    save_notebook_control = None

    def _save_control(label, payload, contains_bytes):
        _name = mo.ui.text(label="Name")

        def _save(_):
            if not _name.value.strip():
                set_research_status("Enter a name before saving.")
                return
            try:
                project_db.save_notebook_result(_name.value.strip(), payload())
            except Exception as _exc:
                set_research_status(f"Save failed: {_exc}")
            else:
                set_research_status("Saved to ProjectDB.")
                set_saved_revision(lambda revision: revision + 1)

        if project_db is None:
            return mo.md("ProjectDB is unavailable. You can still view the results.")
        _items = [_name, mo.ui.button(label=label, on_click=_save)]
        if contains_bytes:
            _items.append(mo.md("This save includes displayed capture bytes."))
        return mo.vstack(_items)

    for _kind, _result in _views.items():
        research_outputs[_kind] = mo.vstack([
            _research_save.render_result(mo, _kind, _result),
            _save_control("Save view", lambda kind=_kind, result=_result: {
                "version": 1, "scope": "view", "views": {kind: result},
            }, _kind in (_research_save.LIBRARIES, _research_save.DIFF)),
        ])

    save_notebook_control = _save_control(
        "Save whole notebook", lambda: _research_save.workspace_payload(state, _views),
        any(kind in _views for kind in (_research_save.LIBRARIES, _research_save.DIFF)),
    )
    return (research_outputs, save_notebook_control)


@app.cell
def saved_research(mo, project_db, saved_revision):
    saved_revision()
    saved_picker = None
    saved_controls = mo.md("ProjectDB is unavailable.")
    if project_db is not None:
        try:
            _options = {f"{name} · {created} · {result_id[:8]}": result_id
                        for result_id, name, created in project_db.list_notebook_results()}
            saved_picker = mo.ui.dropdown(_options, label="Saved result")
            saved_controls = saved_picker if _options else mo.md("No notebook saves yet.")
        except Exception as _exc:
            saved_controls = mo.plain_text(f"Unable to list saved results: {_exc}")
    return (saved_picker, saved_controls)


@app.cell
def reopen_research(mo, project_db, saved_picker, state, mode_mgr, set_wizard_done):
    from memdiver.engine.session_store import SessionSnapshot, restore_state
    from memdiver.ui.views import research as _research_reopen

    reopened_result = None
    if saved_picker is not None and saved_picker.value:
        try:
            _payload = project_db.load_notebook_result(saved_picker.value)
            _views = _payload["views"]
            _items = [_research_reopen.render_result(mo, kind, value) for kind, value in _views.items()]
            if _payload["scope"] == "notebook":
                def _restore(_):
                    restore_state(state, SessionSnapshot(**_payload["workspace"]), mode_mgr)
                    set_wizard_done(True)

                _items.insert(0, mo.ui.button(label="Restore workspace settings", on_click=_restore))
            reopened_result = mo.vstack(_items)
        except Exception as _exc:
            reopened_result = mo.plain_text(f"Unable to reopen saved result: {_exc}")
    return (reopened_result,)


@app.cell
def saved_research_panel(mo, saved_controls):
    mo.vstack([
        mo.md("The Marimo research workspace is in early development."),
        mo.accordion({"Saved results": saved_controls}),
    ])
    return


@app.cell
def saved_research_preview(mo, reopened_result):
    mo.stop(reopened_result is None)
    mo.vstack([mo.md("### Saved result"), reopened_result])
    return


@app.cell
def workspace_layout(
    dir_view_sections,
    ds_controls,
    ds_view_sections,
    ds_widgets,
    file_view_sections,
    get_wizard_done,
    import_preview_el,
    import_result_el,
    import_widgets,
    mo,
    mode_mgr,
    save_toast,
    research_form,
    research_outputs,
    research_status,
    save_notebook_control,
    state,
    ws_toolbar,
):
    """Show the workspace sections and import controls for the active input."""
    mo.stop(not get_wizard_done())

    from memdiver.ui.controls.analysis_panel import render_mode_banner

    toolbar = mo.hstack([
        ws_toolbar.mode_toggle, mo.md(""), ws_toolbar.save_btn, ws_toolbar.new_btn,
    ], justify="space-between")

    elements = [ws_toolbar.header, toolbar, save_notebook_control]
    if research_status():
        elements.append(mo.plain_text(research_status()))
    if save_toast:
        elements.append(save_toast)
    elements.append(mo.md("---"))

    elements.append(render_mode_banner(mo, mode_mgr))

    # Build accordion sections based on input mode
    sections = {}

    if state.input_mode == "dataset":
        selector_ui = mo.vstack([
            mo.hstack([ds_widgets.proto_dd, ds_widgets.tls_dd, ds_widgets.scenario_dd],
                       justify="start", gap=1),
            mo.hstack([ds_widgets.lib_select, ds_widgets.phase_dd,
                        ds_widgets.normalize_cb, ds_widgets.max_runs],
                       justify="start", gap=1, wrap=True),
            mo.hstack([ds_controls.algo_dd, ds_controls.run_btn], justify="start", gap=1),
        ])
        sections["Data Selection & Analysis"] = selector_ui
        sections.update(ds_view_sections)
        if research_form is not None:
            sections["Research views"] = research_form
            sections.update(research_outputs)

    elif state.input_mode == "single_file":
        sections.update(file_view_sections)

    elif state.input_mode == "run_directory":
        sections.update(dir_view_sections)

    # Tools section (always available)
    import_ui = mo.vstack([
        import_widgets.file_browser, import_widgets.categories,
        import_preview_el if import_preview_el else mo.md(""),
        import_widgets.btn,
        import_result_el if import_result_el else mo.md(""),
    ])
    from memdiver.ui.locales import _ as _translate_workspace
    sections[_translate_workspace("Import Raw Dump to MSL")] = import_ui

    if sections:
        elements.append(mo.accordion(sections, lazy=True))
    else:
        elements.append(mo.md("*Loading...*"))

    mo.vstack(elements)
    return


if __name__ == "__main__":
    app.run()
