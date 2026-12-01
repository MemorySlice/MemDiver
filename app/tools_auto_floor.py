"""Select a variance floor and report the oracle verdict."""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD
from memdiver.engine.oracle_memory_screen import shared_memory_index

from ._progress import _emit, _experiment_check_cancelled, _progress_bridge
from .artifact_cache import mmapped_variance
from .key_material import key_material_kwargs
from ._pipeline_common import (
    _consensus_artifacts,
    _ensure_dir,
    _raise_if_locked,
    _resolve_stage_region_filter,
)
from .tools_brute_force import _validate_neighborhood_pad


# ----------------------------------------------------------------------
# auto-floor  (ground-truth-free variance-floor verdict)
# ----------------------------------------------------------------------


def auto_floor(
    *,
    variance_path: str,
    reference_path: str,
    oracle_path: str,
    output_dir: str,
    num_dumps: int,
    oracle_config_path: Optional[str] = None,
    oracle_config: Optional[Dict[str, Any]] = None,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    reduce_kwargs: Optional[Dict[str, Any]] = None,
    coverage: Optional[float] = None,
    correspondence: Optional[float] = None,
    filter_recall: Optional[float] = None,
    min_coverage: float = 0.80,
    positive_control_hex: Optional[str] = None,
    phi0_method: str = "pmin",
    p_min: float = 0.35,
    self_test_trials: int = 8,
    oracle_budget: Optional[int] = None,
    alignment_quality: Optional[float] = None,
    min_alignment: float = 0.5,
    managed_region: bool = False,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
    known_keys_hex: Optional[Sequence[str]] = None,
    expected_keys: Optional[int] = None,
    max_hits: Optional[int] = 1,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the variance-floor analysis and write its verdict and report.

    Read the reference in the region view saved with the variance
    unless a filter is supplied. The result includes an active filter
    because it changes the hit offsets. Supply key material for an
    encrypted Memory Slice reference.

    Supply an oracle and either inline configuration or a TOML
    configuration file. Inline configuration has priority. Set
    *neighborhood_pad* to control the context on either side of a hit.

    Set *max_hits* to collect that many distinct keys instead of stopping
    at the first; ``None`` collects every distinct key the sweep verifies
    (the pipeline's escalation does, ``oracle_budget`` still applies).
    *known_keys_hex* lists keys already verified elsewhere;
    the sweep skips them (and stored copies of them) and reports only
    additional keys. *expected_keys* (a minimum) decides, with a memory-proof
    oracle, whether the windows its screen dropped are re-tested unscreened
    (``engine.screen_fallback``) within *oracle_budget*.
    """
    from memdiver.app.reports import write_auto_floor_artifacts
    from memdiver.app.composition import open_dump
    from memdiver.engine.auto_floor import hit_tier, run_auto_floor
    from memdiver.engine.memory_bound_oracle import bind_memory_context
    from memdiver.engine.oracle import load_oracle, load_oracle_config

    neighborhood_pad = _validate_neighborhood_pad(neighborhood_pad)
    known_keys = _known_keys(known_keys_hex)
    if max_hits is not None and int(max_hits) < 1:
        raise CapabilityError(f"max_hits must be >= 1 or None, got {max_hits}",
                              category=ErrorCategory.INVALID_INPUT)
    region_filter = _resolve_stage_region_filter(
        region_filter, *_consensus_artifacts(variance_path))
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with ExitStack() as _vstack:
        # The oracle bound below and any the sweep binds again to the same
        # reference bytes share one screen index (``engine.oracle_memory_screen``).
        _vstack.enter_context(shared_memory_index())
        try:
            # enter_context runs np.load(mmap_mode="r"); its FileNotFound /
            # OSError / ValueError stay translated exactly as the old np.load.
            variance = _vstack.enter_context(mmapped_variance(variance_path))
            with open_dump(Path(reference_path), region_filter=region_filter,
                           **km) as source:
                source.open()
                if on_source is not None:
                    on_source(source)
                _raise_if_locked(source)
                reference_data = source.read_all()[: len(variance)]
            # Same config contract as ``brute_force`` / ``n_sweep``: an
            # already-parsed ``oracle_config`` wins over the TOML path, so the
            # pipeline's escalate stage can hand over the armed registry
            # entry's config without materialising a temporary file.
            oracle = load_oracle(
                Path(oracle_path),
                dict(oracle_config)
                if oracle_config is not None
                else load_oracle_config(
                    Path(oracle_config_path) if oracle_config_path else None
                ),
            )
            # A memory-proof format oracle searches the reference it sweeps.
            oracle = bind_memory_context(oracle, reference_data)
        except FileNotFoundError as exc:
            raise FileNotFoundServiceError(f"File not found: {exc.filename or exc}") from exc
        except (OSError, ValueError) as exc:
            raise CapabilityError(
                f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
            ) from exc

        positive_control = bytes.fromhex(positive_control_hex) if positive_control_hex else None
        _emit(on_progress, "stage_start", stage="escalate", pct=0.0,
              msg=_sweep_message(len(known_keys)))
        _experiment_check_cancelled(is_cancelled, on_progress)
        af_extra: Dict[str, Any] = {}
        pcb = _progress_bridge(on_progress, "escalate")
        if pcb is not None:
            af_extra["progress_callback"] = pcb
        # Kept inside the mmap block: run_auto_floor reads ``variance`` (it
        # asarray(float64)-copies it up front, so no view escapes).
        result = run_auto_floor(
            variance, reference_data, num_dumps, oracle,
            reduce_kwargs=dict(reduce_kwargs or {}), key_sizes=tuple(key_sizes),
            stride=stride, coverage=coverage, correspondence=correspondence,
            filter_recall=filter_recall, min_coverage=min_coverage,
            positive_control=positive_control, phi0_method=phi0_method,
            p_min=p_min, self_test_trials=self_test_trials,
            oracle_budget=oracle_budget, alignment_quality=alignment_quality,
            min_alignment=min_alignment, managed_region=managed_region,
            neighborhood_pad=neighborhood_pad,
            known_keys=known_keys,
            max_hits=None if max_hits is None else int(max_hits),
            expected_keys=expected_keys,
            **af_extra,
        )
    out = _ensure_dir(Path(output_dir))
    paths = write_auto_floor_artifacts(result, out)
    verdict = result.to_dict()
    # ``hit_tier`` is additive: it lets a caller reconstruct the canonical
    # ``escalation_verdict`` envelope ({**to_dict, "hit_tier"}) without holding
    # the ``AutoFloorResult`` — the web pipeline's escalate stage relies on this.
    verdict["hit_tier"] = hit_tier(result)
    verdict["artifacts"] = {k: str(v) for k, v in paths.items()}
    if region_filter is not None:
        verdict["region_filter"] = region_filter
    _emit(on_progress, "stage_end", stage="escalate", pct=1.0,
          msg=f"{result.verdict} tier={hit_tier(result)}",
          extra={"verdict": result.verdict, "hit_tier": hit_tier(result),
                 "phi_star": result.phi_star, "phi0": result.phi0})
    return verdict


def _known_keys(known_keys_hex: Optional[Sequence[str]]) -> list:
    """Decode the already-verified keys; a malformed entry is an input error."""
    try:
        return [bytes.fromhex(k) for k in known_keys_hex or ()]
    except (TypeError, ValueError) as exc:
        raise CapabilityError(f"known_keys_hex: {exc}",
                              category=ErrorCategory.INVALID_INPUT) from exc


def _sweep_message(known: int) -> str:
    if known:
        return (f"floor-free descending-variance sweep for additional keys "
                f"({known} already verified)")
    return "floor-free descending-variance sweep (brute-force found no hit)"
