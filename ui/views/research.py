"""Compute and render bounded notebook research results."""

from dataclasses import asdict

from memdiver.app.composition import build_analysis_pipeline
from memdiver.core.discovery import RunDiscovery
from memdiver.core.dump_source import RawDumpSource, open_dump
from memdiver.core.keylog_templates import get_template
from memdiver.core.variance import classify_variance, compute_variance
from memdiver.engine.pipeline import _resolve_dump
from memdiver.engine.session_store import snapshot_from_state
from memdiver.ui.views.cross_library import render_cross_library
from memdiver.ui.views.differential_diff import render_differential_diff
from memdiver.ui.views.phase_lifecycle import render_phase_lifecycle
from memdiver.ui.views.variance_map import render_variance_map

VARIANCE = "Cross-run variance map"
LIFECYCLE = "Phase lifecycle"
LIBRARIES = "Cross-library comparison"
DIFF = "Differential diff"


def _read_window(path, offset, length, *, raw_only=False):
    source = open_dump(path)
    if raw_only and not isinstance(source, RawDumpSource):
        raise ValueError("This view requires raw dumps with comparable file layouts.")
    try:
        source.open()
        view = "raw"
        length = min(length, source.size_for(view) - offset)
        return source.read_range(offset, length, view=view) if length > 0 else b""
    finally:
        source.close()


def discover(state, library):
    from memdiver.core.phase_normalizer import PhaseNormalizer

    runs = RunDiscovery.discover_library_runs(
        state.build_lib_dir(library), max_runs=state.max_runs,
        keylog_filename=state.keylog_filename, template=get_template(state.template_name),
    )
    if state.normalize_phases:
        normalizer = PhaseNormalizer()
        for run in runs:
            for mapping in normalizer.normalize_run(run).values():
                mapping.dump_file.canonical_phase = mapping.canonical_phase
    return runs


def compute(kind, state, selection, runs, reports):
    library = selection["Library"]
    if kind == LIFECYCLE:
        phases = sorted({d.canonical_or_raw for run in runs for d in run.dumps})
        coverage = {}
        presence = {}
        types = set()
        for phase in phases:
            report = build_analysis_pipeline(auto_persist=False).analyze_library(
                state.build_lib_dir(library), phase, state.protocol_version,
                keylog_filename=state.keylog_filename, max_runs=state.max_runs,
                template=get_template(state.template_name), normalize=state.normalize_phases,
            )
            coverage[phase] = report.num_runs
            presence[phase] = {hit.secret_type: True for hit in report.hits}
            types.update(presence[phase])
        types.update(secret.secret_type for run in runs for secret in run.secrets)
        return dict(library=library, phases=phases, types=sorted(types),
                    presence=presence, coverage=coverage, run_count=len(runs),
                    version=state.protocol_version)
    if kind == LIBRARIES:
        secret = selection["Secret type"]
        windows = {}
        for report in reports:
            hit = next((h for h in report.hits if h.secret_type == secret), None)
            if hit is None:
                continue
            start = max(0, hit.offset - 64)
            data = _read_window(hit.dump_path, start, hit.offset - start + min(hit.length, 128) + 64)
            windows[report.library] = dict(
                label=f"{report.library} · {hit.dump_path.name} · hit at 0x{hit.offset:x}",
                data=data.hex(), start=start, offset=hit.offset, length=min(hit.length, 128),
            )
        if len(windows) < 2:
            raise ValueError("Choose a secret found in at least two libraries.")
        return dict(secret=secret, windows=list(windows.values()))

    offset = int(selection["Byte offset"])
    if offset < 0:
        raise ValueError("Enter a nonnegative byte offset.")
    dumps = {
        str(run.run_number): dump.path
        for run in runs
        if (dump := _resolve_dump(run, state.selected_phase, state.normalize_phases))
    }
    ids = list(dumps)
    if kind == DIFF:
        ids = [selection["First run"], selection["Second run"]]
        if len(set(ids)) != 2:
            raise ValueError("Select two different runs.")
    if len(ids) < 2 or any(run not in dumps for run in ids):
        raise ValueError("This view needs two runs from the selected phase.")
    buffers = [_read_window(dumps[run], offset, 1024, raw_only=True) for run in ids]
    size = min(map(len, buffers))
    if not size:
        raise ValueError("The chosen offset is outside at least one selected capture.")
    output = dict(offset=offset, captures=[str(dumps[run]) for run in ids])
    if kind == DIFF:
        return dict(output, windows=[buf[:size].hex() for buf in buffers])
    variance = compute_variance(buffers, size)
    return dict(output, values=variance.tolist(), classes=classify_variance(variance).tolist())


def render_result(mo, kind, result):
    inputs = ", ".join(f"{key}={value}" for key, value in result["inputs"].items())
    return mo.vstack([mo.plain_text(inputs), render(mo, kind, result["output"])])


def render(mo, kind, output):
    if kind == LIFECYCLE:
        phases = [p for p in output["phases"] if output["coverage"][p]]
        coverage = mo.ui.table([
            {"Phase": p, "Captures searched": output["coverage"][p],
             "Runs without a searched capture": output.get("run_count", output["coverage"][p]) - output["coverage"][p],
             "Secret types found": len(output["presence"][p])}
            for p in output["phases"]
        ], selection=None)
        return mo.vstack([coverage, render_phase_lifecycle(
            mo, output["library"], phases, output["types"], output["presence"], output["version"],
        )])
    if kind == LIBRARIES:
        return render_cross_library(mo, {
            row["label"]: bytes.fromhex(row["data"]) for row in output["windows"]
        }, output["secret"], 0, windows=output["windows"])
    labels = [f"Run {index}: {path}" for index, path in enumerate(output["captures"], 1)]
    if kind == DIFF:
        return render_differential_diff(
            mo, *(bytes.fromhex(value) for value in output["windows"]),
            *labels, start_offset=output["offset"],
        )
    return mo.vstack([mo.plain_text("\n".join(labels)), render_variance_map(
        mo, output["values"], output["classes"], start_offset=output["offset"],
    )])


def workspace_payload(state, results):
    return {"version": 1, "scope": "notebook", "views": results,
            "workspace": asdict(snapshot_from_state(state))}
