"""Validate candidate bytes with the configured oracle and report the outcomes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from ._progress import (
    _cancel_bridge,
    _emit,
    _experiment_check_cancelled,
    _progress_bridge,
    _raise_cancelled,
)
from .key_material import key_material_kwargs
from ._pipeline_common import (
    _dump_json,
    _ensure_dir,
    _read_reference_bytes,
    _resolve_stage_region_filter,
    logger,
)


# ----------------------------------------------------------------------
# brute-force
# ----------------------------------------------------------------------


def _validate_pcap_caps(
    pcap_max_records: Optional[int], pcap_max_challenges: Optional[int]
) -> None:
    """Reject a pcap parse cap below 1, on every surface.

    Validated at this shared layer so all four surfaces agree with the web
    router's ``ge=1``. Without it the CLI, MCP and library paths accepted 0 and
    negatives, and the consequence was a SILENT FALSE NEGATIVE: a cap of 0
    yields zero decryption challenges, so a genuine key reports "0 confirmed" --
    indistinguishable from the key not being in the dump. A negative cap was
    worse: it reached ``challenges[:-1]`` (dropping a challenge) and surfaced a
    negative ``records_returned`` in the JSON the web UI and any corpus
    aggregate consume. ``None`` means "leave the default alone" and is allowed.

    Shared by :func:`brute_force` (which runs the oracle) and
    :func:`inspect_pcap` (which reports the caps in force), so the arm step can
    never accept a cap the run itself would reject.
    """
    for name, value in (
        ("pcap_max_records", pcap_max_records),
        ("pcap_max_challenges", pcap_max_challenges),
    ):
        if value is not None and int(value) < 1:
            raise CapabilityError(
                f"{name} must be >= 1 (got {value}); omit it to keep "
                f"the default. A cap below 1 verifies nothing, so a real key "
                f"would be reported as unconfirmed.",
                category=ErrorCategory.INVALID_INPUT,
            )


#: The verification resource every pcap run uses unless told otherwise -- the
#: first-party one for TLS over TCP and TLS 1.3 over QUIC. Named here, once,
#: because it is now the default of four things that must agree:
#: :func:`_pcap_oracle_config`, :func:`brute_force`, :func:`n_sweep`, and the
#: MCP/CLI spellings of the last two. (``builtin_oracle.build_resource`` keeps
#: its own identical default for the config-file path, which never passes
#: through a producer.)
DEFAULT_RESOURCE_TYPE = "tls-pcap"


def _pcap_oracle_config(
    pcap_path: str,
    tls_client_random: Optional[str],
    pcap_max_records: Optional[int],
    pcap_max_challenges: Optional[int],
    resource_type: str = DEFAULT_RESOURCE_TYPE,
) -> Dict[str, Any]:
    """Assemble the pcap oracle's resource spec.

    Shared by :func:`brute_force` and :func:`n_sweep` so both reach the pcap
    oracle through ONE spelling of the spec. A sweep that verified under a
    different config than the brute force would report a different confirmed
    set for the same key, and the divergence would look like a key that only
    sometimes survives -- exactly the false signal this harness exists to rule
    out.

    ``resource_type`` names the registered verification resource
    (``engine.resources.builtin_oracle.RESOURCE_FACTORIES``). It defaults to the
    first-party ``"tls-pcap"``, so behaviour is unchanged, but it is an explicit
    parameter rather than a literal buried in this body: the resource registry
    is now extensible out-of-tree (the ``memdiver.oracles`` entry-point group),
    and a hardcoded type would make every such resource unreachable from here.
    Trust is NOT inherited from this argument -- see
    :func:`_pcap_oracle_trusted`.

    Only a cap the caller actually asked for is forwarded: an absent key leaves
    the resource/oracle defaults untouched (see builtin_oracle's config).
    :func:`_validate_pcap_caps` runs here so every caller of the pcap oracle
    rejects a sub-1 cap identically.
    """
    config: Dict[str, Any] = {"resource_type": resource_type, "pcap": pcap_path}
    if tls_client_random:
        config["client_random"] = tls_client_random
    _validate_pcap_caps(pcap_max_records, pcap_max_challenges)
    if pcap_max_records is not None:
        config["max_records_per_direction"] = int(pcap_max_records)
    if pcap_max_challenges is not None:
        config["max_challenges"] = int(pcap_max_challenges)
    return config


def _validate_resource_type(resource_type: str) -> None:
    """Refuse an unregistered ``resource_type`` before any oracle is loaded.

    Reachable only because C4a promoted ``resource_type`` to a real
    :func:`brute_force` / :func:`n_sweep` parameter (and a ``--resource-type``
    CLI flag), which also made a typo reachable. Left unchecked, an unknown name
    reaches ``build_resource``'s ``ValueError`` inside the oracle LOADER, where
    it is re-wrapped as ``OracleLoadError`` -- a bare ``RuntimeError`` no
    surface funnels -- and the user gets a traceback instead of the list of
    names they could have typed. That is precisely the failure mode C4a exists
    to remove, so it is caught here, fail-fast, with the registry in the
    message.

    NOT folded into :func:`_pcap_oracle_config`: that builder is also the
    documented way to construct a spec for a type that is deliberately absent
    (the provenance tests do exactly that), and a builder that refused unknown
    names could no longer express "what if this were installed". Two call sites
    share this one function for the same reason they share
    :func:`_pcap_oracle_trusted`.
    """
    from memdiver.engine.resources.builtin_oracle import (
        is_registered_resource_type,
        registered_resource_types,
    )

    if not is_registered_resource_type(resource_type):
        raise CapabilityError(
            f"unknown resource_type {resource_type!r}; registered: "
            f"{list(registered_resource_types())}. Out-of-tree resources are "
            f"registered by installing a package that advertises the "
            f"'memdiver.oracles' entry-point group; "
            f"inspect_pcap(detect_protocols=True) reports which resource_type "
            f"a given capture needs.",
            category=ErrorCategory.INVALID_INPUT,
        )


def _pcap_oracle_trusted(config: Dict[str, Any]) -> bool:
    """Check whether *config*'s resource may skip the untrusted-code load sandbox.

    THE one place the trusted-load decision is made for the builtin resource
    oracle, shared by :func:`brute_force` (``oracle_trusted=``) and
    :func:`n_sweep` (``load_oracle(sandbox=)``) so the two surfaces cannot
    disagree about whether the same spec is trusted.

    The exemption exists for our own in-tree factories, whose input is a pcap --
    data, not executable -- and whose parse of a large capture would be
    misread as a hang under the sandbox's tight caps. It is granted per
    RESOURCE TYPE and not per config, because ``resource_type`` may now name an
    out-of-tree factory from the ``memdiver.oracles`` entry-point group. Passing
    the exemption on to one of those would make merely installing a package an
    arbitrary-code-execution path: the plugin's import and ``build_oracle``
    would run unsandboxed in this process and in every brute-force worker.
    """
    from memdiver.engine.resources.builtin_oracle import is_first_party_resource_type

    return is_first_party_resource_type(str(config.get("resource_type", "")))


def _pcap_protocol_refusal(
    pcap_path: str, resource_type: str, exc: Exception
) -> CapabilityError:
    """Turn a pcap-oracle parse failure into an error that says what IS there.

    The oracle's own message is honest but one-sided: ``no complete TLS
    handshake found in 'capture.pcap'`` describes what was LOOKED FOR. A user
    who captured QUIC, or captured the wrong interface, reads it as "MemDiver
    is broken" because it never mentions the two QUIC associations sitting in
    the file. So the message is kept verbatim (it is the precise diagnosis
    whenever the capture really is TLS) and the detector's answer is appended to
    it.

    THE refusal rule -- ask, never guess:

    * **Several decryptable protocols** -> ``PRECONDITION``, listing them and
      demanding an explicit ``resource_type``. Picking one would verify against
      a different protocol's records than the caller meant and report a real key
      as unconfirmed, which looks exactly like a key that is not there. Mirrors
      :func:`_select_pcap_field_session`'s multi-session refusal, for the same
      reason and in the same shape.
    * **Exactly one, and it is not the type we were told to use** ->
      ``PRECONDITION`` naming it, because the fix is a single argument away and
      the caller cannot be expected to know the registry.
    * **Otherwise** (nothing registered can decrypt what is there, or the one
      thing that can is already what we tried) -> ``INVALID_INPUT``, the
      category this path has always used, carrying the original message plus the
      inventory and the registered types.

    Shared by :func:`brute_force` and :func:`n_sweep` so the two cannot describe
    the same capture differently. Detection never raises (see
    :func:`~memdiver.engine.resources.protocol_detect.detect_protocols`), so
    this helper cannot fail on top of the failure it is explaining.
    """
    from memdiver.engine.resources.builtin_oracle import registered_resource_types
    from memdiver.engine.resources.protocol_detect import detect_protocols

    candidates = detect_protocols(pcap_path)
    decryptable = tuple(c for c in candidates if c.decryptable)
    registered = list(registered_resource_types())
    # The choice is between RESOURCE TYPES, not protocols: ``tls-pcap`` reads
    # both TLS-over-TCP and QUIC, so a capture holding the two offers one type,
    # and demanding a pick between identical names would be a dead end.
    offered = list(dict.fromkeys(c.resource_type for c in decryptable))

    if len(offered) > 1:
        return CapabilityError(
            f"capture {pcap_path!r} carries {len(offered)} protocols this "
            f"build can decrypt; name one with "
            f"resource_type ({offered}). There "
            f"is no default on purpose: verifying a key against the wrong "
            f"protocol's records reports a real key as unconfirmed. Found: "
            f"{'; '.join(c.describe() for c in decryptable)}.",
            category=ErrorCategory.PRECONDITION,
        )
    if len(offered) == 1 and offered[0] != resource_type:
        only = decryptable[0]
        return CapabilityError(
            f"capture {pcap_path!r} holds no {resource_type!r} session, but it "
            f"does hold {only.protocol} ({only.detail}); re-run with "
            f"resource_type={only.resource_type!r}. Original parse error: {exc}",
            category=ErrorCategory.PRECONDITION,
        )
    inventory = (
        "; ".join(c.describe() for c in candidates)
        if candidates
        else "no protocol MemDiver can name (an unreadable capture, or one with "
        "no IP traffic)"
    )
    return CapabilityError(
        f"Invalid input: {exc}. Detected in {pcap_path!r}: {inventory}. "
        f"Registered resource types: {registered}.",
        category=ErrorCategory.INVALID_INPUT,
    )


def _corpus_axes_kwargs(dump_path: str) -> Dict[str, Any]:
    """Resolve the corpus axes the analysed dump is an instance of.

    Returns exactly the axis keywords :func:`_persist_ground_truth_hits`
    accepts, so a caller that has a dump path can stamp a whole ledger batch
    with one ``**`` splat and no axis name is ever spelled twice.

    :func:`core.corpus_axes.axes_from_dump_path` returns ``None`` — never
    raises — for any path outside the corpus layout (an ad-hoc dump the operator
    pointed at, a reference slab that is not inside a run directory). That is
    not an error: the row is still written, with the dump path recorded and
    every other axis left at the ledger's own default.

    ``canonical_phase`` is deliberately reported as ``""``. A canonical phase is
    positional across a run's SIBLING dumps (see
    :class:`core.corpus_axes.CorpusAxes`), so it cannot be derived from one path
    at all; inventing one here would make the ledger's identity key mutate as
    soon as an unrelated sibling dump appeared in the same run.
    """
    from memdiver.core.corpus_axes import axes_from_dump_path

    axes = axes_from_dump_path(dump_path)
    if axes is None:
        return {"dump_path": str(dump_path)}
    return {
        "library": axes.library,
        "protocol_version": axes.protocol_version,
        "library_version": axes.library_version,
        "scenario": axes.scenario,
        "run_number": axes.run_number,
        "phase": axes.phase,
        "canonical_phase": "",
        "dump_path": str(axes.dump_path or dump_path),
    }


def _persist_ground_truth_hits(
    hits: list,
    *,
    confirmed_by: str,
    project_name: str,
    library: str = "",
    protocol_version: str = "",
    library_version: str = "unknown",
    scenario: str = "",
    run_number: int = 0,
    phase: str = "",
    canonical_phase: str = "",
    dump_id: str = "",
    dump_path: str = "",
) -> Optional[str]:
    """Best-effort: file confirmed brute-force hits into the ground-truth ledger.

    Bridges the oracle path (confirmed hits, no DB handle) into ProjectDB via the
    composition root. Returns the run_id, or ``None`` when the DB is unavailable
    or persistence fails — it never raises, since the brute-force result is
    already computed and written.

    The corpus axes say what the analysed dump is an instance of; without them
    every ledger row lands with empty ``library`` / ``protocol_version`` /
    ``scenario`` / ``run_number`` / ``phase`` / ``dump_path`` columns and the
    proof ledger cannot be sliced by anything. Build them with
    :func:`_corpus_axes_kwargs`; each keeps a default so a caller with no dump
    path still writes a usable row.
    """
    from memdiver.app.composition import resolve_project_db

    db = resolve_project_db()
    if db is None:
        return None
    try:
        return db.record_ground_truth_run(
            hits,
            confirmed_by=confirmed_by,
            project_name=project_name,
            library=library,
            # ``ground_truth.version`` IS the protocol version; the DB keeps the
            # historical column/parameter name, this layer uses the axis name.
            version=protocol_version,
            library_version=library_version,
            scenario=scenario,
            run_number=run_number,
            phase=phase,
            canonical_phase=canonical_phase,
            dump_id=dump_id,
            dump_path=dump_path,
        ) or None
    except Exception:
        logger.warning("ground-truth persistence failed", exc_info=True)
        return None
    finally:
        db.close()


PARTIAL_COVERAGE_CODE = "brute_force.partial_coverage"
#: Diagnostic code of a sweep refused because the oracle failed its pre-sweep
#: self-test (``engine.auto_floor.sweep_oracle_self_test``).
ORACLE_UNHEALTHY_CODE = "brute_force.oracle_unhealthy"


def _validate_neighborhood_pad(neighborhood_pad: int) -> int:
    """Reject a negative per-side neighborhood pad through the standard funnel.

    Zero is legal (it means "attach only the hit itself"); a negative pad would
    silently invert the slice bounds and emit a nonsense window.
    """
    pad = int(neighborhood_pad)
    if pad < 0:
        raise CapabilityError(
            f"neighborhood_pad must be >= 0, got {pad}",
            category=ErrorCategory.INVALID_INPUT,
        )
    return pad


def _window_label(key_sizes: Sequence[int]) -> str:
    """Human phrase for the window widths a run tested ("32-byte", "32/48-byte")."""
    sizes = sorted({int(k) for k in key_sizes})
    if not sizes:
        return "candidate"
    return "/".join(str(k) for k in sizes) + "-byte"


def _smaller_stride_hint(stride: int) -> str:
    """Suggest a smaller stride when one is available."""
    halved = stride // 2
    if halved > 1:
        return f"--stride {halved} or 1"
    return "--stride 1"


def _partial_coverage_diagnostic(
    *,
    candidates_tested: int,
    candidates_possible: int,
    stride: int,
    coverage_fraction: float,
    key_sizes: Sequence[int],
) -> Diagnostic:
    """Explain a zero-hit run that only examined part of the candidate space.

    A stride-``s`` grid tests only offsets that are multiples of ``s``, so a
    secret that is not ``s``-aligned is never handed to the oracle at all. That
    run still ends "succeeded" with zero hits, which is indistinguishable from
    "the key is not in this dump" unless we say so — this diagnostic is that
    difference.
    """
    return Diagnostic(
        code=PARTIAL_COVERAGE_CODE,
        message=(
            f"No candidate was confirmed. The search tested "
            f"{candidates_tested:,} of {candidates_possible:,} possible "
            f"{_window_label(key_sizes)} windows ({coverage_fraction * 100:.1f}%): "
            f"stride={stride} only tests offsets that are multiples of {stride}, "
            f"so a secret that is not {stride}-aligned cannot be found at this "
            f"setting. Re-run with a smaller stride (e.g. "
            f"{_smaller_stride_hint(stride)}) to widen coverage."
        ),
        severity=Severity.WARNING,
        details={
            "candidates_tested": int(candidates_tested),
            "candidates_possible": int(candidates_possible),
            "stride": int(stride),
            "coverage_fraction": float(coverage_fraction),
            "key_sizes": [int(k) for k in key_sizes],
        },
    )


def _oracle_unhealthy_diagnostic(oracle_health: Dict[str, Any]) -> Diagnostic:
    """Explain a sweep that never ran because the oracle failed its self-test.

    WARNING rather than a raised error: the run still completes with a coded,
    structured INCONCLUSIVE outcome (the same ``inconclusive_reason="oracle"``
    escalation reports), and ``hits.json`` records it for every surface.
    """
    detail = oracle_health.get("detail") or "oracle failed its self-test"
    return Diagnostic(
        code=ORACLE_UNHEALTHY_CODE,
        message=(
            f"The oracle failed its self-test ({detail}), so no candidate was "
            "tested and no hit is reported: an oracle that accepts random input "
            "would 'verify' every candidate. Fix the oracle and re-run."
        ),
        severity=Severity.WARNING,
        details={"oracle_health": dict(oracle_health)},
    )


def _sweep_warnings(result: Any, key_sizes: Sequence[int]) -> List[Dict[str, Any]]:
    """The diagnostics a finished sweep carries (at most one applies)."""
    if _was_refused(result):
        return [_oracle_unhealthy_diagnostic(result.oracle_health or {}).to_dict()]
    if result.verified_count == 0 and result.coverage_fraction < 1.0:
        return [
            _partial_coverage_diagnostic(
                candidates_tested=result.candidates_tested,
                candidates_possible=result.candidates_possible,
                stride=result.stride,
                coverage_fraction=result.coverage_fraction,
                key_sizes=key_sizes,
            ).to_dict()
        ]
    return []


def _was_refused(result: Any) -> bool:
    """Whether the engine refused the sweep (duck-typed: results without the flag never were)."""
    return bool(getattr(result, "refused", False))


def _oracle_gate_fields(result_dict: Dict[str, Any]) -> Dict[str, Any]:
    """The self-test keys of ``hits.json`` the producer's return mirrors."""
    return {k: result_dict[k] for k in ("oracle_health", "verdict", "inconclusive_reason")
            if k in result_dict}


#: brute-force was asked for a key size the candidate regions were not refined for.
REFINE_KEY_SIZES_CODE = "scudo.refine_key_sizes"


def _refuse_unrefined_key_sizes(candidates_path: Path,
                                key_sizes: Sequence[int]) -> None:
    """Refuse key sizes a window-refined ``candidates.json`` was not cut for.

    A Scudo ``search-reduce`` with window refinement (the default;
    :mod:`memdiver.engine.chunk_window_refine`) writes the runs of windows that
    survived FOR ITS key sizes. A key of another size can straddle a boundary
    that was cut, so testing it there would miss it without a word -- the
    refusal names the two ways out instead. An artifact without an enabled
    ``refinement`` block (the generic pipeline, an unrefined Scudo run, an
    older file) is left alone, as is one that cannot be read or holds key sizes
    that are not integers: the engine reports those itself.
    """
    try:
        payload = json.loads(candidates_path.read_text())
    except (OSError, ValueError):
        return
    refinement = payload.get("refinement") if isinstance(payload, dict) else None
    if not isinstance(refinement, dict) or not refinement.get("enabled"):
        return
    try:
        refined = {int(k) for k in refinement.get("key_sizes", ())}
        asked = sorted({int(k) for k in key_sizes} - refined)
    except (TypeError, ValueError):
        return
    if asked:
        raise CapabilityError(
            f"the candidate regions were refined to key windows of "
            f"{sorted(refined)} bytes, but brute-force was asked for {asked}: a "
            "key of another size can straddle a boundary the refinement cut. "
            "Run search-reduce again with these key sizes (--key-sizes), or with "
            "window refinement off (--no-window-refine).",
            category=ErrorCategory.PRECONDITION, code=REFINE_KEY_SIZES_CODE,
            details={"refined_key_sizes": sorted(refined), "key_sizes": asked})


def brute_force(
    *,
    candidates_path: str,
    reference_path: str,
    output_dir: str,
    oracle_path: Optional[str] = None,
    oracle_config_path: Optional[str] = None,
    oracle_config: Optional[Dict[str, Any]] = None,
    pcap_path: Optional[str] = None,
    tls_client_random: Optional[str] = None,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    resource_type: str = DEFAULT_RESOURCE_TYPE,
    persist_ground_truth: bool = False,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    jobs: int = 0,
    exhaustive: bool = True,
    state_path: Optional[str] = None,
    top_k: int = 10,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
    variance_threshold: Optional[float] = None,
    expected_keys: Optional[int] = None,
    screen_fallback_budget: Optional[int] = None,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate candidate windows with an oracle and write ``hits.json``.

    Reuse the region filter recorded in ``candidates.json`` unless the caller
    supplies a filter. The artifact records an active filter, and its hit
    offsets are relative to that filtered view.

    Supply one oracle source. For a packet-capture oracle,
    *pcap_max_records* limits the application-data records per direction
    and *pcap_max_challenges* limits retained challenges. The defaults
    are 16 records per direction and no challenge cap. Inspect the capture
    with the same limits to identify truncated verification coverage.
    *resource_type* selects a registered capture resource and defaults
    to ``tls-pcap``.

    Set *persist_ground_truth* to record confirmed hits in the project
    database when it is available. The rows record the source path and
    any corpus axes resolved from it. *neighborhood_pad* controls the
    per-side context read from *state_path* around a confirmed hit.

    A memory-proof format oracle screens candidates first; when the
    screened sweep proves fewer distinct keys than *expected_keys* (none,
    when unset), the rejected candidates are re-tested unscreened within
    *screen_fallback_budget* oracle calls (default
    ``engine.screen_fallback.DEFAULT_SCREEN_FALLBACK_BUDGET``), recorded as
    ``memory_context["screen_fallback"]`` in ``hits.json``.

    Supply key material for an encrypted MSL reference. The optional
    progress and cancellation callbacks report and control the run.
    """
    from memdiver.engine.brute_force import run_brute_force
    from memdiver.engine.progress import Cancelled
    from memdiver.engine.resources.tls_pcap import PcapParseError
    from memdiver.engine.vol3_emit import resolve_variance_threshold

    if bool(oracle_path) == bool(pcap_path):
        raise CapabilityError(
            "Provide exactly one of oracle_path or pcap_path",
            category=ErrorCategory.INVALID_INPUT,
        )
    neighborhood_pad = _validate_neighborhood_pad(neighborhood_pad)

    bf_oracle_kwargs: Dict[str, Any] = {}
    if pcap_path:
        from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
        resolved_oracle_path = BUILTIN_ORACLE_PATH
        oracle_label = Path(pcap_path).name
        _validate_resource_type(resource_type)
        pcap_config = _pcap_oracle_config(
            pcap_path, tls_client_random, pcap_max_records, pcap_max_challenges,
            resource_type,
        )
        bf_oracle_kwargs["oracle_config"] = pcap_config
        # Not an unconditional True: the sandbox exemption belongs to
        # first-party resource types only (see :func:`_pcap_oracle_trusted`).
        bf_oracle_kwargs["oracle_trusted"] = _pcap_oracle_trusted(pcap_config)
    else:
        resolved_oracle_path = oracle_path
        oracle_label = Path(oracle_path).name
        bf_oracle_kwargs["oracle_config_path"] = (
            Path(oracle_config_path) if oracle_config_path else None
        )
        # An already-parsed config wins over the TOML path: ``run_brute_force``
        # only falls back to ``load_oracle_config(oracle_config_path)`` when
        # ``oracle_config`` is None, so passing both is safe and the file stays
        # the CLI/MCP route. Deliberately NOT accompanied by ``oracle_trusted``
        # — that exemption belongs to first-party resource oracles only (see
        # :func:`_pcap_oracle_trusted`); a configured BYO oracle is still
        # untrusted code and keeps ``validate_oracle_sandboxed``.
        if oracle_config is not None:
            bf_oracle_kwargs["oracle_config"] = dict(oracle_config)

    _refuse_unrefined_key_sizes(Path(candidates_path), key_sizes)
    region_filter = _resolve_stage_region_filter(
        region_filter, Path(candidates_path))
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        reference = _read_reference_bytes(
            reference_path, km, on_source, region_filter)
        _emit(on_progress, "stage_start", stage="brute_force", pct=0.0,
              msg=f"oracle={oracle_label}")
        _experiment_check_cancelled(is_cancelled, on_progress)
        bf_extra: Dict[str, Any] = {}
        pcb = _progress_bridge(on_progress, "brute_force")
        if pcb is not None:
            bf_extra["progress_callback"] = pcb
        # Cancellation has to reach INSIDE the sweep. The check above fires only
        # once, before any candidate is tested; at the stride-1 default the grid
        # holds ~700k windows, so without this the brute-force stage ignores a
        # cancel for the entire run and ``check_cancel`` in the engine hot-loop
        # is dead code on the web and MCP surfaces.
        cev = _cancel_bridge(is_cancelled)
        if cev is not None:
            bf_extra["cancel_event"] = cev
        result = run_brute_force(
            Path(candidates_path),
            reference,
            Path(resolved_oracle_path),
            key_sizes=tuple(key_sizes),
            stride=stride,
            jobs=jobs,
            exhaustive=exhaustive,
            state_path=Path(state_path) if state_path else None,
            top_k=top_k,
            neighborhood_pad=neighborhood_pad,
            expected_keys=expected_keys,
            fallback_budget=screen_fallback_budget,
            **bf_oracle_kwargs,
            **bf_extra,
        )
    except Cancelled:
        # The sweep observed the cancel token mid-grid. Re-express it as the app
        # layer's canonical cancel signal so it is indistinguishable from one
        # caught at a stage boundary — this must NOT fall through to the
        # INVALID_INPUT funnel below and be reported to the user as a bad input.
        _raise_cancelled(on_progress)
        raise  # pragma: no cover - _raise_cancelled always raises
    except FileNotFoundError as exc:
        raise FileNotFoundServiceError(f"File not found: {exc.filename or exc}") from exc
    except PcapParseError as exc:
        # PcapParseError (a bare ``Exception`` subclass) can surface eagerly from
        # a pcap oracle's ``ResourceOracle.__init__`` — e.g. a ``tls_client_random``
        # that matches no captured session, or a capture holding no TLS handshake
        # at all. Caught ahead of the generic funnel below so the refusal can say
        # what the capture DOES hold instead of only what was looked for; the
        # oracle's own message is carried through verbatim.
        if not pcap_path:  # pragma: no cover - only a BYO oracle raising ours
            raise CapabilityError(
                f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
            ) from exc
        raise _pcap_protocol_refusal(str(pcap_path), resource_type, exc) from exc
    except (OSError, ValueError) as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    out = _ensure_dir(Path(output_dir))
    hits_path = out / "hits.json"
    result_dict = result.to_dict()
    # Every hit that reaches here was confirmed by *something*: ``run_brute_force``
    # only records a candidate once the oracle returned truthy for it (both the
    # serial and the parallel path append on ``ok``), so a hit can never be an
    # unconfirmed candidate. A pcap hit is a proven decryption of real captured
    # traffic; a BYO-oracle hit is the user's own oracle vouching for it. Stamp
    # both with their provenance — the single ``hit_source`` below is also what
    # the ground-truth ledger records, so the two labels cannot drift.
    hit_source = "pcap" if pcap_path else "oracle"
    for hit in result_dict.get("hits", []):
        hit["verified"] = True
        hit["confirmed_by"] = hit_source
    if region_filter is not None:
        result_dict["region_filter"] = region_filter
    _dump_json(result_dict, hits_path)
    # Opt-in: file the oracle-confirmed hits into the ground-truth ledger. This
    # is the bridge from the oracle path (which owns confirmed hits but no DB
    # handle) into ProjectDB; it no-ops when DuckDB is absent and never fails the
    # brute-force run (hits.json is already written).
    ground_truth_run_id: Optional[str] = None
    if persist_ground_truth and result_dict.get("hits"):
        ground_truth_run_id = _persist_ground_truth_hits(
            result_dict["hits"],
            confirmed_by=hit_source,
            project_name=Path(reference_path).stem or "oracle-run",
            # ``reference_path`` IS the dump this sweep searched (the CLI spells
            # it ``--dump``), so it is the authoritative axis source; a path
            # outside the corpus layout degrades to defaults, never an error.
            **_corpus_axes_kwargs(reference_path),
        )
    # Resolve the static/dynamic variance cutoff to a concrete value (never
    # ``None``) so the web reducer can seed its convergence preview from the
    # exact threshold the emit stage will use instead of hardcoding the default.
    resolved_vt = resolve_variance_threshold(variance_threshold)
    # Coverage rides EVERY run, hit or miss: a forensics reader needs to know how
    # much of the candidate space was never examined before reading "1 hit" as
    # "exactly one key present". Only the WARNING is conditional on zero hits.
    coverage = {
        "candidates_tested": result.candidates_tested,
        "candidates_possible": result.candidates_possible,
        "stride": result.stride,
        "coverage_fraction": result.coverage_fraction,
    }
    warnings = _sweep_warnings(result, key_sizes)
    gate = _oracle_gate_fields(result_dict)
    msg = (f"{result.verified_count} hits / {result.total_candidates} candidates"
           if not _was_refused(result) else "refused: the oracle failed its self-test")
    _emit(on_progress, "stage_end", stage="brute_force", pct=1.0,
          msg=msg,
          extra={"verified_count": result.verified_count,
                 "total_candidates": result.total_candidates,
                 "variance_threshold": resolved_vt,
                 "hits": result_dict.get("hits", []),
                 **coverage,
                 "warnings": warnings,
                 **gate})
    return {
        "hits_path": str(hits_path),
        "verified_count": result.verified_count,
        "total_candidates": result.total_candidates,
        "exit_code": result.exit_code,
        "hits": result_dict.get("hits", []),
        "ground_truth_run_id": ground_truth_run_id,
        **coverage,
        "warnings": warnings,
        **gate,
    }
