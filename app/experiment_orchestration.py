"""Capture and analyse memory dumps from a controlled experiment.

The CLI, HTTP worker, and MCP tool share the capture, consensus,
verification, and export stages.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

import numpy as np

from memdiver.core.install_hints import (CAPTURE_BACKEND_HINT,
                                        missing_package_message)
from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)

from ._progress import _emit, _experiment_check_cancelled

logger = logging.getLogger(__name__)


def _experiment_capture(
    orch: Any,
    target_path: Path,
    num_runs: int,
    output_dir: Path,
    on_progress: Optional[Callable[..., None]],
) -> Any:
    """Capture the experiment runs and report dump counts by tool."""
    _emit(
        on_progress, "stage_start", stage="capture", pct=0.0,
        msg=f"capturing {num_runs} runs across {len(orch.available_tools)} tools",
    )
    exp = orch.run_experiment(target_path, num_runs, output_dir)
    dump_summary: Dict[str, int] = {}
    for tool_name, tool_dir in exp.tool_dirs.items():
        dumps = sorted(list(Path(tool_dir).glob("*/*.dump"))
                       + list(Path(tool_dir).glob("*/*.msl")))
        dump_summary[tool_name] = len(dumps)
        _emit(
            on_progress, "progress", stage="capture", pct=1.0,
            msg=f"{tool_name}: {len(dumps)} dumps",
            extra={"tool": tool_name, "dumps": len(dumps)},
        )
    _emit(
        on_progress, "stage_end", stage="capture", pct=1.0,
        msg=f"captured {sum(dump_summary.values())} dumps total",
        extra={"dumps_per_tool": dump_summary},
    )
    return exp


def _experiment_consensus_phase(
    tool_dirs: Dict[str, Any],
    key_material: Optional[Dict[str, Any]],
    on_source: Optional[Callable[[Any], None]],
    on_progress: Optional[Callable[..., None]],
    region_filter: Optional[str] = None,
    *,
    force: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Build a consensus for each capture tool with at least two dumps.

    Offsets refer to the consensus projection. With an MSL region filter,
    the projection contains only the selected regions. Set ``force`` to
    bypass the consensus memory-budget check.
    """
    from memdiver.engine.consensus_service import build_consensus

    tools = list(tool_dirs.items())
    _emit(on_progress, "stage_start", stage="consensus", pct=0.0,
          msg=f"folding consensus for {len(tools)} tools")
    per_tool: Dict[str, Dict[str, Any]] = {}
    for idx, (tool_name, tool_dir) in enumerate(tools):
        pct = (idx + 1) / max(len(tools), 1)
        dumps = sorted(list(Path(tool_dir).glob("*/*.dump"))
                       + list(Path(tool_dir).glob("*/*.msl")))
        if len(dumps) < 2:
            _emit(on_progress, "progress", stage="consensus", pct=pct,
                  msg=f"{tool_name}: not enough dumps ({len(dumps)}); skipping",
                  extra={"tool": tool_name, "skipped": True})
            continue
        cm = build_consensus(
            dumps, key_material=key_material or {}, on_source=on_source,
            region_filter=region_filter, force=force,
        )
        aligned = cm.get_aligned_candidates()
        volatile = cm.get_volatile_regions()
        per_tool[tool_name] = {
            "consensus": cm, "dump_paths": dumps,
            "aligned": aligned, "volatile": volatile,
        }
        _emit(on_progress, "progress", stage="consensus", pct=pct,
              msg=f"{tool_name}: {len(aligned)} aligned, {len(volatile)} volatile regions",
              extra={"tool": tool_name, "aligned_regions": len(aligned),
                     "volatile_regions": len(volatile), "num_dumps": len(dumps),
                     # Structured alignment notes for this tool's build
                     # (e.g. ``classification_basis_mixed``); usually [].
                     "diagnostics": cm.alignment_report.diagnostic_dicts})
    _emit(on_progress, "stage_end", stage="consensus", pct=1.0,
          msg=f"consensus ready for {len(per_tool)} tools",
          extra={"tools": list(per_tool.keys())})
    return per_tool


def _experiment_scan_for_key(verify: Callable, aligned: Sequence[Any],
                             reference: bytes, ciphertext: bytes) -> bool:
    """Test each 32-byte window within the aligned regions against the AES-CBC sample."""
    from memdiver.engine.verification import (
        HAS_CRYPTO,
        VERIFICATION_IV,
        VERIFICATION_PLAINTEXT,
    )

    if not HAS_CRYPTO:
        return False
    for region in aligned:
        for off in range(region.start, region.end - 31):
            if verify(reference[off:off + 32], ciphertext,
                      VERIFICATION_IV, VERIFICATION_PLAINTEXT):
                return True
    return False


def _experiment_render_plugin(pattern: Any, export_format: str) -> Optional[str]:
    """Render a YARA rule or a version 2 Volatility 3 plugin.

    Use the key span from the pattern when present. Return ``None`` for
    other formats or if recipe validation fails. Log validation failures.
    """
    from memdiver.architect.yara_exporter import (
        YaraExporter,
        key_locator_from_pattern,
    )

    key_offset, key_length = key_locator_from_pattern(pattern)
    if export_format in ("volatility3", "vol3"):
        from memdiver.architect import vol3_recipe
        try:
            return vol3_recipe.render(vol3_recipe.recipe_from_pattern(
                pattern, name=vol3_recipe.recipe_name_for(pattern.get("name")),
                key_offset=key_offset, key_length=key_length,
                provenance={"generator": "memdiver.app.experiment_orchestration"}))
        except vol3_recipe.RecipeError as exc:  # no plugin, the experiment goes on
            logger.warning("experiment: no vol3 plugin for %s: %s", pattern.get("name"), exc)
            return None
    if export_format == "yara":
        return YaraExporter.export(
            pattern, key_offset=key_offset, key_length=key_length,
        )
    return None


def _experiment_emit_plugin(cm: Any, volatile: Sequence[Any], tool_name: str,
                            output_dir: Path, export_format: str) -> Optional[Path]:
    """Export a pattern around the largest volatile region.

    Use up to 32 bytes of context on each side. Treat zero-variance
    bytes as static. Use the volatile region as the key span in the
    exported detector. Return the output path if export succeeds.
    """
    if not volatile:
        return None
    from memdiver.architect.pattern_generator import PatternGenerator

    best = max(volatile, key=lambda r: r.end - r.start)
    ctx_pad = 32
    exp_offset = max(0, best.start - ctx_pad)
    exp_end = min(cm.size, best.end + ctx_pad)
    reference = cm.reference_bytes[exp_offset:exp_end]
    var_slice = cm.variance[exp_offset:exp_end]
    if isinstance(var_slice, np.ndarray):
        static_mask = (var_slice == 0.0).tolist()
    else:
        static_mask = [v == 0.0 for v in var_slice]
    if not reference:
        return None
    pattern = PatternGenerator.generate(
        reference, static_mask, f"{tool_name}_aes256_key")
    if not pattern:
        return None
    # The volatile region *is* the key region and the window was padded around
    # it by ``ctx_pad``, so the key's position inside the exported pattern is
    # known exactly. Attach it the way ``vol3_emit`` does, so both the YARA
    # meta and the vol3 template's KEY_OFFSET/KEY_LENGTH read one value.
    pattern["key_offset"] = best.start - exp_offset
    pattern["key_length"] = best.end - best.start
    plugin_content = _experiment_render_plugin(pattern, export_format)
    if not plugin_content:
        return None
    plugins_dir = Path(output_dir) / "plugins"
    plugins_dir.mkdir(parents=True, exist_ok=True)
    ext = ".py" if export_format in ("volatility3", "vol3") else ".yar"
    plugin_path = plugins_dir / f"{tool_name}_aes256_key{ext}"
    plugin_path.write_text(plugin_content)
    return plugin_path


def _experiment_verify_phase(
    per_tool: Dict[str, Dict[str, Any]],
    metadata: Dict[str, Any],
    output_dir: Path,
    export_format: str,
    convergence: bool,
    max_fp: int,
    on_progress: Optional[Callable[..., None]],
    force: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Verify candidates and attempt a detector export for each capture tool.

    Check candidates from the reference projection with ciphertext made
    from the first run's key. Export uses the largest volatile region.
    If requested, run a convergence sweep with ``max_fp`` and ``force``.
    """
    from memdiver.engine.verification import (
        AesCbcVerifier,
        VERIFICATION_IV,
        VERIFICATION_PLAINTEXT,
    )

    verifier = AesCbcVerifier()
    verify = verifier.verify
    tools = list(per_tool.items())
    _emit(on_progress, "stage_start", stage="verify", pct=0.0,
          msg=f"verifying {len(tools)} tools")
    first_key = bytes.fromhex(metadata["runs"][0]["key_hex"])
    ciphertext = verifier.create_ciphertext(
        first_key, VERIFICATION_PLAINTEXT, VERIFICATION_IV)

    results: Dict[str, Dict[str, Any]] = {}
    for idx, (tool_name, info) in enumerate(tools):
        cm, dumps = info["consensus"], info["dump_paths"]
        aligned, volatile = info["aligned"], info["volatile"]
        dec_verified = _experiment_scan_for_key(
            verify, aligned, cm.reference_bytes, ciphertext)
        plugin_path = _experiment_emit_plugin(
            cm, volatile, tool_name, output_dir, export_format)
        tool_result: Dict[str, Any] = {
            "tool": tool_name,
            "format": "MSL (.msl)" if tool_name == "memslicer" else "Raw (.dump)",
            "num_dumps": len(dumps),
            "volatile_regions": len(volatile),
            "aligned_regions": len(aligned),
            "decryption_verified": dec_verified,
            "plugin_saved": str(plugin_path) if plugin_path else None,
        }
        if convergence:
            from memdiver.engine.convergence import run_convergence_sweep
            from memdiver.engine.serializer import serialize_convergence_result
            sweep = run_convergence_sweep(dumps, max_fp=max_fp,
                                          force=force)
            tool_result["convergence"] = serialize_convergence_result(sweep)
        results[tool_name] = tool_result
        _emit(on_progress, "progress", stage="verify",
              pct=(idx + 1) / max(len(tools), 1),
              msg=f"{tool_name}: decryption "
                  f"{'verified' if dec_verified else 'not verified'}",
              extra=tool_result)
    _emit(on_progress, "stage_end", stage="verify", pct=1.0,
          msg=f"verified {len(results)} tools",
          extra={"tool_results": results})
    return results


def experiment_result(
    *,
    target: str,
    output_dir: str,
    num_runs: int = 10,
    tools: Optional[Sequence[str]] = None,
    export_format: str = "volatility3",
    convergence: bool = False,
    max_fp: int = 0,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Capture a target repeatedly and analyse the dumps by capture tool.

    Build one consensus per tool with at least two dumps. Verify key
    candidates and attempt a detector export. Set ``convergence`` to
    include a convergence sweep for each tool.

    Pass ``on_progress(event, **fields)`` to receive stage events.
    The cancellation callback is checked before capture and after capture.
    A missing target raises ``FileNotFoundServiceError``. A backend
    preflight failure raises ``CapabilityError``.

    Use ``region_filter`` to select the MSL regions in the consensus
    projection. The result records the normalized filter when supplied.
    Set ``force`` to bypass the consensus and sweep memory-budget checks.
    """
    from memdiver.core.region_view_filter import region_filter_note

    try:
        region_filter = region_filter_note(region_filter)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT,
        ) from exc

    target_path = Path(target).expanduser()
    if not target_path.is_file():
        _emit(on_progress, "error", error=f"target not found: {target_path}")
        raise FileNotFoundServiceError(f"target not found: {target_path}")

    orch = _capture_orchestrator(tools)
    if not orch.available_tools:
        raise CapabilityError(
            CAPTURE_BACKEND_HINT,
            category=ErrorCategory.PRECONDITION, code="missing_backend",
        )

    _experiment_check_cancelled(is_cancelled, on_progress)
    exp = _experiment_capture(
        orch, target_path, num_runs, Path(output_dir), on_progress)
    _experiment_check_cancelled(is_cancelled, on_progress)
    per_tool = _experiment_consensus_phase(
        exp.tool_dirs, key_material, on_source, on_progress,
        region_filter=region_filter, force=force)
    tool_results = _experiment_verify_phase(
        per_tool, exp.metadata, Path(output_dir),
        export_format, convergence, max_fp, on_progress, force=force)
    result = {
        "tool_results": tool_results,
        "tools_used": list(per_tool.keys()),
        "target": str(target_path),
        "num_runs": num_runs,
    }
    capture_warnings = _experiment_capture_warnings(exp.metadata)
    if capture_warnings:
        result["capture_warnings"] = capture_warnings
    if region_filter is not None:
        result["region_filter"] = region_filter
    return result


def _experiment_capture_warnings(metadata: Any) -> list:
    """Prefix each capture warning with its run number and tool."""
    warnings = []
    runs = metadata.get("runs", []) if isinstance(metadata, dict) else []
    for run in runs:
        for tool, report in (run.get("capture_reports") or {}).items():
            for line in report.get("summary_warnings") or []:
                warnings.append(f"run {run.get('run')} [{tool}]: {line}")
    return warnings


#: Dump tools :func:`capture_result` accepts.
CAPTURE_TOOLS = ("memslicer", "lldb", "fridump")


def _capture_extra_required(message: str = CAPTURE_BACKEND_HINT) -> CapabilityError:
    """Build a precondition error with the capture installation hint."""
    return CapabilityError(
        message, category=ErrorCategory.PRECONDITION,
        status=412, code="capture.extra_required",
    )


def _require_capture_extra(tools: Sequence[str] | None, available_tools: Sequence[Any]) -> None:
    """Raise the installation error if no backend is available and a requested tool needs the extra."""
    if not available_tools and set(tools or CAPTURE_TOOLS) & {"memslicer", "fridump"}:
        raise _capture_extra_required()


def _import_dump_orchestrator() -> Any:
    """Import the dump orchestrator or raise a missing-backend error."""
    try:
        from memdiver.core.dump_driver import DumpOrchestrator
    except ImportError as exc:  # pragma: no cover - environmental
        raise CapabilityError(
            f"experiment backend unavailable: {exc}. "
            + missing_package_message("The dump-driver backend"),
            category=ErrorCategory.UNSUPPORTED, code="missing_backend",
        ) from exc
    return DumpOrchestrator


def _capture_orchestrator(tools: Sequence[str] | None) -> Any:
    """Create the orchestrator and check the requested capture backends.

    The capture command, experiment, and HTTP submission route share
    this check. Report a backend probe failure with its cause and the
    capture installation hint.
    """
    orchestrator_cls = _import_dump_orchestrator()
    try:
        orch = orchestrator_cls(tools=list(tools) if tools else None)
    except Exception as exc:
        raise _capture_extra_required(
            f"Capture backend detection failed ({type(exc).__name__}: {exc}). "
            f"{CAPTURE_BACKEND_HINT}") from exc
    _require_capture_extra(tools, orch.available_tools)
    return orch


def capture_result(
    target: Any,
    output: str,
    tool: str = "memslicer",
    device: Optional[str] = None,
    max_region_size: Optional[int] = None,
    include_large_readonly: bool = False,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Capture one memory dump from an existing process.

    Give a PID or a process name. For Android, a package name is also
    accepted. The device defaults to ``local``. Other forms are ``usb``,
    ``usb:<frida-device-id>``, and ``remote:<host>[:<port>]``.

    Return the capture report as a dictionary. Read ``skipped`` for
    reported skipped regions and ``summary_warnings`` for their summary.
    An unavailable backend raises ``CapabilityError``. A failed
    capture can return ``ok=False`` with an error in the report.
    """
    from memdiver.core.capture_target import parse_target
    from memdiver.core.dump_driver import CaptureOptions

    try:
        if tool not in CAPTURE_TOOLS:
            raise ValueError(f"unknown tool {tool!r} (expected one of "
                             f"{', '.join(CAPTURE_TOOLS)})")
        capture_target = parse_target(target, device)
        if max_region_size is not None and max_region_size <= 0:
            raise ValueError("max_region_size must be positive")
        if timeout is not None and timeout <= 0:
            raise ValueError("timeout must be positive")
    except ValueError as exc:
        raise CapabilityError(f"Invalid input: {exc}",
                              category=ErrorCategory.INVALID_INPUT) from exc
    orch = _capture_orchestrator([tool])
    if not orch.available_tools:
        raise CapabilityError(
            f"dump tool {tool!r} is not available. {CAPTURE_BACKEND_HINT}",
            category=ErrorCategory.PRECONDITION, code="missing_backend")
    output_path = Path(output).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    report = orch.capture(capture_target, output_path, tool, CaptureOptions(
        max_region_size=max_region_size,
        include_large_readonly=include_large_readonly, timeout=timeout))
    return report.to_dict()
