"""``verify_vol3_plugin`` (D3: verifying the emitted plugin).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_vol3_verify``, not the facade.
"""

from __future__ import annotations

import re
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.vol3_subproc import (
    DEFAULT_TIMEOUT_SECONDS as _VOL3_DEFAULT_TIMEOUT_SECONDS,
)
from memdiver.engine.vol3_verify import DEFAULT_MAX_HITS as _VOL3_DEFAULT_MAX_HITS

from .composition import open_dump_source
from ._pipeline_common import _raise_if_locked, logger
from .tools_export_pattern import _resolve_key_material
from .tools_locate_key import _needle_from_key_hex


# ---------------------------------------------------------------------------
# D3 — VERIFYING the plugin we emit, in both of the ways a user runs it
# ---------------------------------------------------------------------------
#
# ``scan_yara_rule`` (D1) runs the YARA half of an export. The Volatility3 half
# had the same hole and a worse one: for most of this repo's life an emitted
# plugin was checked only by ``ast.parse`` and substring assertions over the
# generated text, so a plugin that could not be IMPORTED -- let alone find a key
# -- passed every test in the suite. Phase B's four real bugs were all found by
# RUNNING things, one of them a vol3 export that disagreed with the YARA rule it
# embedded.
#
# ``engine/vol3_verify.py`` (in-process) and ``engine/vol3_subproc.py``
# (subprocess) were written to make that repeatable and were reachable from NO
# surface at all -- the same shape of hole ``engine/yara_scan.py`` sat in before
# D1. This producer is both of them, on all four surfaces.
#
# Why BOTH paths and not just the cheap one: they answer different questions and
# on this machine they answer with different framework versions. In-process
# asks "does the plugin work against the Volatility3 MemDiver imports?"
# (measured 2.27.0 here). Subprocess asks "does it work the way the user runs
# it?" -- ``vol -p <dir> -f <dump> <module>.<Class>`` against the user's own
# checkout (measured 2.27.1 here, from a tree whose ``pip show`` says 2.27.1 and
# whose bare ``import volatility3`` says 2.28.2). A verification result that
# does not name the framework that produced it is worthless, which is why every
# row carries its ``mode_used`` and its RESOLVED ``framework_version``.

#: Which runtime ran the plugin.
#:
#: * ``"auto"`` (the default) prefers IN-PROCESS -- the PyPI ``volatility3`` in
#:   MemDiver's own environment -- and falls back to an external launcher. That
#:   ordering is the user's stated requirement ("by default the pypi version
#:   should be used but users should also be able to set the path to the actual
#:   tool") and it is also the only order that can serve a ``.msl``: see
#:   :data:`VOL3_MODE_SUBPROCESS` below.
#: * ``"in_process"`` forces :mod:`engine.vol3_verify`.
#: * ``"subprocess"`` forces :mod:`engine.vol3_subproc`.
VOL3_MODE_AUTO = "auto"
VOL3_MODE_IN_PROCESS = "in_process"
VOL3_MODE_SUBPROCESS = "subprocess"
VOL3_MODES = (VOL3_MODE_AUTO, VOL3_MODE_IN_PROCESS, VOL3_MODE_SUBPROCESS)

#: What HAPPENED to one dump. Three-valued, and the third value is the one this
#: producer exists to keep separate from a zero:
#:
#: * ``"verified"``   — the plugin ran over this dump's bytes. ``run`` is
#:                      present and its ``match_count`` is a measurement.
#: * ``"unreadable"`` — the dump could not be opened. ``run`` is ``None``.
#: * ``"unsupported"``— the requested MODE cannot address this dump's bytes at
#:                      all. ``run`` is ``None``. MEASURED, not theoretical:
#:                      ``vol`` takes a bare file path and never goes through
#:                      MemDiver's container layer, so on an ``.msl`` it scans
#:                      the CONTAINER FILE. On the ground-truth run that means
#:                      it reports the key at 371752 where every MemDiver
#:                      coordinate says 370672 — skewed by the container's own
#:                      header size (1080 bytes for that import; it is not a
#:                      constant), i.e. a confident WRONG offset, not a zero.
#:                      A wrong answer is worse than no answer, so a forced
#:                      ``subprocess`` over a container refuses this dump and
#:                      says why.
VERIFY_VERIFIED = "verified"
VERIFY_UNREADABLE = "unreadable"
VERIFY_UNSUPPORTED = "unsupported"
VERIFY_PLUGIN_STATUSES = (VERIFY_VERIFIED, VERIFY_UNREADABLE, VERIFY_UNSUPPORTED)

#: The cross-dump verdict, in :data:`YARA_SCAN_VERDICTS`' four-valued shape and
#: for its reasons — only ONE of the four is an absence.
#:
#: * ``"hit"``          — the plugin fired on at least one dump.
#: * ``"no_hit"``       — at least one dump was scanned end to end with no row,
#:                        and no such zero was degraded. The ONLY value that may
#:                        be read as "this plugin does not fire here".
#: * ``"inconclusive"`` — nothing fired, and every zero came off a degraded run
#:                        (a view that sized to 0 bytes), so the zeros are
#:                        unproven.
#: * ``"not_run"``      — no dump was verified at all: no runtime was usable for
#:                        them, or every dump was unreadable. Claims NOTHING,
#:                        and in particular is what a forced ``subprocess`` over
#:                        an ``.msl`` returns instead of a zero.
VERIFY_HIT = "hit"
VERIFY_NO_HIT = "no_hit"
VERIFY_INCONCLUSIVE = "inconclusive"
VERIFY_NOT_RUN = "not_run"
VERIFY_PLUGIN_VERDICTS = (
    VERIFY_HIT, VERIFY_NO_HIT, VERIFY_INCONCLUSIVE, VERIFY_NOT_RUN,
)

#: How the plugin was supplied. Echoed so a reader need not re-derive it from
#: which request field happened to be set.
VERIFY_INTAKE_PATH = "path"
VERIFY_INTAKE_SOURCE = "source"

VERIFY_PLUGIN_NOT_RUN_CODE = "analysis.verify_plugin.not_run"
VERIFY_PLUGIN_INCONCLUSIVE_CODE = "analysis.verify_plugin.inconclusive"
VERIFY_PLUGIN_NO_HIT_CODE = "analysis.verify_plugin.no_hit"
VERIFY_PLUGIN_PARTIAL_CODE = "analysis.verify_plugin.partial"
VERIFY_PLUGIN_UNREADABLE_CODE = "analysis.verify_plugin.unreadable"
VERIFY_PLUGIN_UNSUPPORTED_CODE = "analysis.verify_plugin.unsupported"
VERIFY_PLUGIN_ZERO_BYTES_CODE = "analysis.verify_plugin.zero_bytes"
VERIFY_PLUGIN_VERSION_SKEW_CODE = "analysis.verify_plugin.version_skew"
VERIFY_PLUGIN_KEY_MISSING_CODE = "analysis.verify_plugin.key_not_recovered"
VERIFY_PLUGIN_HITS_CAPPED_CODE = "analysis.verify_plugin.hits_capped"
VERIFY_PLUGIN_COUNT_ONLY_CODE = "analysis.verify_plugin.count_only"
VERIFY_PLUGIN_PID_UNPROVEN_CODE = "analysis.verify_plugin.pid_unproven"

#: Whether a verified row carries its per-hit LIST. ``True`` is the default on
#: every surface, exactly as :data:`DEFAULT_INCLUDE_MATCHES` is for D1, and for
#: the same reason: an unselective pattern (the emitter's default 64-byte pad
#: over a zero run) fires thousands of times per dump and each hit carries the
#: key hex, so the payload has to be boundable independently of the run.
DEFAULT_INCLUDE_HITS = True


def _verify_plugin_source(
    plugin_path: Optional[str], plugin_source: Optional[str],
) -> Tuple[str, str, Optional[Path]]:
    """Resolve the emitted plugin to ``(intake, source_text, path_or_None)``.

    Exactly ONE of the two forms, named by BOTH names in the refusal and with
    no precedence between them — the posture :func:`scan_yara_rule` takes over
    its two rule forms, for its reason: silently preferring one would hand back
    a confident verification of a plugin the caller did not mean to test.

    The existence probe is wrapped, and that guard is load-bearing rather than
    defensive. An emitted plugin's SOURCE is ~20 KB, which is far longer than
    ``NAME_MAX`` on every ordinary filesystem, and ``Path.is_file()`` RAISES
    ``OSError`` (ENAMETOOLONG) for such a value instead of returning ``False``.
    So a caller who puts the source text in ``plugin_path=`` by mistake would
    get a bare ``OSError`` traceback out of a path check rather than this
    module's own refusal. Same guard, for the same measured reason, as
    ``_score_json_from_args`` in ``cli/pipeline.py``.
    """
    if (plugin_path is None) == (plugin_source is None):
        raise CapabilityError(
            "verify_vol3_plugin() takes exactly ONE of plugin_path= (a .py "
            "file on disk) or plugin_source= (the plugin's Python text); "
            + ("both were supplied" if plugin_path is not None else "neither was")
            + ". There is no precedence between them.",
            category=ErrorCategory.INVALID_INPUT,
        )
    if plugin_source is not None:
        return VERIFY_INTAKE_SOURCE, plugin_source, None
    path = Path(str(plugin_path)).expanduser()
    try:
        exists = path.is_file()
    except OSError:
        exists = False
    if not exists:
        raise FileNotFoundServiceError(f"File not found: {path}")
    return VERIFY_INTAKE_PATH, path.read_text(), path


def _verify_plugin_hits_from_rows(rows: Sequence[Dict[str, Any]]) -> List[Any]:
    """Turn ``vol``'s ``-r json`` rows into the same ``Vol3Hit``s in-process makes.

    One shape for both runtimes is the whole point: the payload's ``run`` block
    is built by :func:`_verify_plugin_run` from a list of ``Vol3Hit``, so a
    caller comparing an in-process verification against a subprocess one is
    comparing like with like rather than two hand-shaped dicts that agreed on
    the day they were written.

    Columns are read BY NAME, never by position, so a reordered ``_COLUMNS`` in
    the emitted template cannot silently swap ``KeyOffset`` for
    ``PatternOffset``.
    """
    from memdiver.engine.vol3_verify import Vol3Hit

    hits: List[Any] = []
    for row in rows:
        pattern_offset = int(row["PatternOffset"])
        key_absolute = int(row["KeyOffset"])
        hits.append(Vol3Hit(
            offset=pattern_offset,
            # ``vol`` does not print PATTERN_LENGTH as a column, so the window
            # width comes from the plugin's own module constant, read by the
            # caller and passed in below.
            length=0,
            key_offset=key_absolute - pattern_offset,
            key_length=int(row["KeyLength"]),
            key_hex=str(row["KeyHex"]),
            key_entropy=float(row["KeyEntropy"]),
            static_ratio=float(row["StaticRatio"]),
        ))
    return hits


def _verify_plugin_run(
    *,
    plugin_class_name: str,
    layer_scanned: str,
    layer_bytes: int,
    window_length: int,
    hits: Sequence[Any],
    match_count: int,
    expected_offset: Optional[int],
    anchor_bytes: int,
    anchor_distinct_bytes: int,
    key_bytes: Optional[bytes],
    include_hits: bool,
) -> Dict[str, Any]:
    """ONE run's payload, in ONE shape whichever runtime produced it.

    ``expected_offset_reported`` is EXACT membership with no tolerance, which is
    :class:`engine.vol3_verify.Vol3VerifyReport`'s own choice and is kept here
    deliberately: the failure this instrument exists to catch is "the plugin
    reported a hit 64 bytes from the real key", and a tolerance would score
    that as a near miss instead of the miss it is.

    ``key_recovered`` is the strongest single claim available — not "a hit
    landed near the key" but "the plugin handed back the key's exact bytes" —
    and is ``None``, never ``False``, when no ``key_hex`` was supplied. It is
    computed over the RETAINED hits, so ``hits_capped`` below is the flag that
    says a ``False`` might be an artefact of the cap rather than a real absence.

    ``include_hits=False`` REMOVES the ``hits`` key rather than emptying it, for
    the reason :func:`_yara_scan_payload` removes ``matches``: an empty list
    would make a count-only row with thousands of firings indistinguishable
    from a proven-clean one to ``len(run["hits"])``, and an absent key cannot be
    misread as an empty one.
    """
    retained = list(hits)
    reported = expected_offset is not None and any(
        hit.key_absolute_offset == expected_offset for hit in retained
    )
    per_mib = match_count / (layer_bytes / (1024 * 1024)) if layer_bytes else 0.0
    run: Dict[str, Any] = {
        "plugin_class_name": plugin_class_name,
        "layer_scanned": layer_scanned,
        "layer_bytes": layer_bytes,
        "window_length": window_length,
        "match_count": match_count,
        "hits_retained": len(retained),
        # A FLOOR on ``hits`` (never on ``match_count``, which is always the
        # honest total) — and the reason ``key_recovered`` may be a false
        # negative, so it is published rather than inferred.
        "hits_capped": match_count > len(retained),
        "expected_offset": expected_offset,
        "expected_offset_reported": reported,
        "key_recovered": (
            None if key_bytes is None
            else any(hit.key_hex == key_bytes.hex() for hit in retained)
        ),
        "anchor_bytes": anchor_bytes,
        # The single most predictive number for selectivity: an anchor of 128
        # zero bytes has ``anchor_distinct_bytes == 1`` and fires anywhere a
        # long zero run exists, however high its static ratio looks.
        "anchor_distinct_bytes": anchor_distinct_bytes,
        "matches_per_mib": round(per_mib, 4),
    }
    if include_hits:
        run["hits"] = [
            {
                "offset": hit.offset,
                "length": window_length,
                "key_offset": hit.key_offset,
                "key_absolute_offset": hit.key_absolute_offset,
                "key_length": hit.key_length,
                "key_hex": hit.key_hex,
                "key_entropy": hit.key_entropy,
                "static_ratio": hit.static_ratio,
            }
            for hit in retained
        ]
    else:
        run["hits_omitted"] = True
    return run


def _verify_plugin_row(
    path: Path,
    *,
    status: str,
    mode_used: Optional[str] = None,
    framework_version: Optional[Sequence[int]] = None,
    view: Optional[str] = None,
    run: Optional[Dict[str, Any]] = None,
    detail: str = "",
) -> Dict[str, Any]:
    """One dump's row, in ONE shape whatever happened to that dump.

    ``run`` is ``None`` on every row that is not ``"verified"``, mirroring
    :func:`_yara_scan_row`'s ``scan``: there is simply no ``match_count: 0`` on
    an unreadable or unsupported row for a falsy check to misread as a proven
    absence.

    ``mode_used`` and ``framework_version`` are per-ROW rather than per-request
    because under ``mode="auto"`` the fallback can legitimately differ per dump
    (in-process for a container, the launcher for a flat dump), and because a
    result that does not name the framework that produced it cannot be acted on
    — three Volatility3 trees commonly coexist on one machine and they disagree.
    """
    if status not in VERIFY_PLUGIN_STATUSES:
        raise ValueError(
            "unknown verify-plugin status " + repr(status) + "; expected one of "
            + ", ".join(repr(s) for s in VERIFY_PLUGIN_STATUSES))
    if (status == VERIFY_VERIFIED) != (run is not None):
        raise ValueError(
            "verify-plugin status " + repr(status) + " contradicts run payload "
            + ("present" if run is not None else "absent"))
    return {
        "dump_path": str(path),
        "name": path.name,
        "status": status,
        # Why this dump was not verified; "" on a verified row.
        "detail": detail,
        "mode_used": mode_used,
        "framework_version": list(framework_version) if framework_version else None,
        # The view the bytes came from. ``None`` in subprocess mode, where the
        # bytes are whatever ``vol`` mapped off the path — which is exactly why
        # a container is refused there rather than reported in the wrong space.
        "view": view,
        "run": run,
    }


def _verify_row_degraded(run: Dict[str, Any]) -> bool:
    """True when a verified row did NOT cover any bytes.

    The quiet false-absence channel, and the same one
    :func:`_yara_row_degraded` guards: a view that sizes to 0 — an empty file,
    or an ``.msl`` whose container holds nothing this view can project — is
    handed to the plugin, reports no error, finds nothing, and would otherwise
    fall straight into ``dumps_no_hit``. Declaring a plugin non-firing having
    compared ZERO bytes is the worst instance of a silent all-clear.
    """
    return not run["layer_bytes"]


#: Wall-clock ceiling for ONE subprocess plugin run, re-exported from the
#: engine rather than re-literalled so the CLI flag, the Pydantic model and the
#: MCP tool advertise the same budget the library applies.
VOL3_SUBPROC_TIMEOUT_S = _VOL3_DEFAULT_TIMEOUT_SECONDS

#: Hits RETAINED per dump, from :mod:`engine.vol3_verify`, for the same reason.
VOL3_MAX_HITS = _VOL3_DEFAULT_MAX_HITS


class _VerifyShape(NamedTuple):
    """The per-REQUEST facts both runners need to shape a row identically.

    The whole value of running a plugin two ways is that the two answers are
    comparable; twelve repeated keyword arguments across two call sites is how
    that stops being true. Handing both runners one object makes a divergence a
    type error rather than a subtly different payload.
    """

    plugin_class: str
    window_length: int
    anchor_bytes: int
    anchor_distinct: int
    expected_offset: Optional[int]
    key_bytes: Optional[bytes]
    pid: Optional[int]
    max_hits: int
    include_hits: bool


def _verify_plugin_class_name(source: str) -> str:
    """The emitted plugin's class name, read out of its own text.

    Read from the source rather than derived from a filename because the
    emitter derives the two independently — the same reason
    :func:`engine.vol3_subproc.plugin_module_name` reads it.
    """
    match = re.search(r"^class\s+(\w+)\s*\(", source, re.M)
    if match is None:
        raise CapabilityError(
            "the supplied plugin declares no class at all, so there is "
            "nothing to run. Pass an emitted Volatility3 plugin (the "
            "``vol3`` format of export_key_pattern / export_pattern).",
            category=ErrorCategory.INVALID_INPUT,
        )
    return match.group(1)


def _verify_in_process(
    source: Any,
    *,
    source_text: str,
    path: Path,
    view: str,
    flat_file: bool,
    shape: _VerifyShape,
) -> Dict[str, Any]:
    """Run the plugin in THIS interpreter, over bytes MemDiver resolved.

    The byte-source choice mirrors :func:`engine.yara_scan.scan_source`'s
    exactly, and for its reasons:

    * a raw dump read in its ``raw`` view goes through
      :func:`engine.vol3_verify.run_over_file`, which registers a flat
      ``physical.FileLayer`` — the file offset IS the view offset there, and it
      is the only option that does not materialise a multi-GB dump;
    * everything else goes through :func:`~engine.vol3_verify.run_over_buffer`
      with the PROJECTED view, because an ``.msl``'s bytes have to be decrypted
      and/or VAS-projected before an offset means anything. This is the branch
      that makes a container verifiable at all, and it is why ``mode="auto"``
      prefers this runtime.

    Note what ``run_over_file`` deliberately does NOT do: it never runs
    Volatility3's ``LayerStacker``. MemDiver's flat dumps carry an ELF header
    with ``e_type = ET_DYN``, so the stacker would wrap the dump in an
    ``Elf64Layer`` exposing ~6 KB of an 11 MB file and the scan would see
    nothing. The emitted plugin's own layer walk is what handles that in the
    subprocess path, where the stacker DOES run.
    """
    from memdiver.engine.vol3_verify import run_over_buffer, run_over_file

    extra_config = {"pid": shape.pid} if shape.pid is not None else None
    if flat_file:
        report = run_over_file(
            source_text, Path(source.path),
            expected_offset=shape.expected_offset,
            extra_config=extra_config,
            max_hits=shape.max_hits,
        )
    else:
        report = run_over_buffer(
            source_text, source.read_all(view),
            expected_offset=shape.expected_offset,
            extra_config=extra_config,
            max_hits=shape.max_hits,
        )
    return _verify_plugin_row(
        path,
        status=VERIFY_VERIFIED,
        mode_used=VOL3_MODE_IN_PROCESS,
        framework_version=report.framework_version,
        view=view,
        run=_verify_plugin_run(
            plugin_class_name=report.plugin_class_name,
            layer_scanned=report.layer_scanned,
            layer_bytes=report.layer_bytes,
            window_length=shape.window_length,
            hits=report.hits,
            match_count=report.match_count,
            expected_offset=shape.expected_offset,
            anchor_bytes=shape.anchor_bytes,
            anchor_distinct_bytes=shape.anchor_distinct,
            key_bytes=shape.key_bytes,
            include_hits=shape.include_hits,
        ),
    )


def _verify_subprocess(
    *,
    path: Path,
    plugin_file: Path,
    launcher: Any,
    framework_version: Optional[Sequence[int]],
    layer_bytes: int,
    timeout_s: int,
    shape: _VerifyShape,
) -> Dict[str, Any]:
    """Run the plugin through a REAL ``vol`` launcher, the way a user does.

    ``--pid`` and any other plugin flag go in ``plugin_args``, appended AFTER
    the target, because ``vol``'s CLI is an argparse subcommand parser: the same
    flag placed before the plugin name exits 2 with "unrecognized arguments"
    (measured against the author's 2.27.1 checkout).

    The hit list is capped HERE rather than by the launcher, so ``match_count``
    stays the honest total: ``vol`` has no cap to ask for, and truncating the
    count as well as the list would turn a selectivity measurement into a
    reading of ``max_hits``. The one bound is ``run_plugin``'s stdout cap
    (``vol3_subproc.NAMED_STDOUT_CAP``, 64 MiB of JSON rows): past it the run
    raises and the dump is reported unreadable instead of with a total.
    """
    from memdiver.engine.vol3_subproc import run_plugin

    plugin_args: List[str] = []
    if shape.pid is not None:
        plugin_args += ["--pid", str(shape.pid)]
    rows = run_plugin(
        launcher, plugin_file, path,
        plugin_args=plugin_args, timeout=timeout_s,
    )
    hits = _verify_plugin_hits_from_rows(rows)
    return _verify_plugin_row(
        path,
        status=VERIFY_VERIFIED,
        mode_used=VOL3_MODE_SUBPROCESS,
        framework_version=framework_version,
        # ``None`` on purpose: ``vol`` mapped the FILE, not a MemDiver view. The
        # only reason that is comparable to the in-process row at all is that a
        # container never reaches this runner — it is refused as
        # ``"unsupported"`` upstream.
        view=None,
        run=_verify_plugin_run(
            plugin_class_name=shape.plugin_class,
            # The plugin walks ``layer.dependencies`` down to the lowest layer
            # by default, so the bytes it scanned are the FILE's. Named for what
            # it is rather than borrowed from the in-process layer name.
            layer_scanned="file",
            layer_bytes=layer_bytes,
            window_length=shape.window_length,
            hits=hits[:shape.max_hits],
            match_count=len(hits),
            expected_offset=shape.expected_offset,
            anchor_bytes=shape.anchor_bytes,
            anchor_distinct_bytes=shape.anchor_distinct,
            key_bytes=shape.key_bytes,
            include_hits=shape.include_hits,
        ),
    )


#: Pulls ``PATTERN_LENGTH`` out of an emitted plugin's text.
#:
#: Needed because ``vol`` does not print the window width as a column, so the
#: subprocess path has no other way to report a hit's ``length`` — and reporting
#: ``0`` there while in-process reports 560 would make the two runtimes
#: incomparable, which is the one thing this producer must not allow.
_VERIFY_PATTERN_LENGTH = re.compile(r"^PATTERN_LENGTH\s*=\s*(\d+)\s*$", re.M)

#: Pulls ``PATTERN_NAME`` out, for naming the temp module a ``plugin_source``
#: intake is written to. Only cosmetic — ``plugin_module_name`` reads the CLASS
#: out of the source itself.
_VERIFY_PATTERN_NAME = re.compile(r"^PATTERN_NAME\s*=\s*[\"'](.*)[\"']\s*$", re.M)


def _verify_plugin_window_length(source: str) -> int:
    match = _VERIFY_PATTERN_LENGTH.search(source)
    return int(match.group(1)) if match else 0


def _verify_plugin_module_stem(source: str) -> str:
    match = _VERIFY_PATTERN_NAME.search(source)
    stem = re.sub(r"\W+", "_", match.group(1)) if match else "memdiver_plugin"
    # A leading digit is a legal filename and an illegal module name, and
    # ``vol -p`` addresses the file AS a module.
    return stem if stem and not stem[0].isdigit() else f"p_{stem}"


def _verify_plugin_runtime(
    *, mode: str, vol_bin: Optional[str], vol_python: Optional[str],
) -> Dict[str, Any]:
    """Resolve BOTH runtimes and describe them, before a single dump is opened.

    The returned block is the part of the payload that makes a verification
    actionable, and it is not optional decoration. Three Volatility3 trees
    commonly coexist on one machine and they disagree; on this one the PyPI
    package MemDiver imports is 2.27.0 while the author's checkout answers
    2.27.1 as a script (and 2.28.2 to a bare ``import``, from the same venv,
    because an editable install's finder points at a sibling). A row that says
    "1 hit at 370672" without saying which framework produced it cannot be
    reproduced, so ``framework_version`` is resolved for both runtimes and
    ``versions_agree`` states the answer rather than leaving it to be eyeballed.

    The launcher's version is read by :func:`engine.vol3_subproc.probe_version`,
    which probes WITH ``cwd`` set to the launcher's own directory. Do not
    "simplify" that away: the script directory shadows the editable finder, so
    it is the only invocation whose answer matches what ``vol.py`` will load.
    """
    from memdiver.engine import vol3_subproc
    from memdiver.engine.vol3_verify import HAS_VOLATILITY3, framework_version

    in_process: Dict[str, Any] = {"available": bool(HAS_VOLATILITY3)}
    in_process["framework_version"] = (
        list(framework_version()) if HAS_VOLATILITY3 else None
    )

    # Resolved again for the runner's use. Resolution only STATS files -- the
    # expensive part, ``probe_version``, ran once inside
    # ``_verify_plugin_runtime`` above -- so this is deliberately a second cheap
    # call rather than a launcher threaded out of a function whose job is to
    # describe runtimes.
    launcher = vol3_subproc.resolve_launcher(vol_bin=vol_bin, vol_python=vol_python)
    subprocess_block: Dict[str, Any] = {
        "available": launcher is not None,
        "framework_version": None,
        # The launcher's identity, in full. ``cwd`` and ``python`` are as
        # load-bearing as the path: which framework a checkout's ``vol.py``
        # loads depends on all three.
        "launcher": launcher.describe() if launcher else None,
        "argv": list(launcher.argv) if launcher else None,
        "cwd": str(launcher.cwd) if launcher else None,
        "python": launcher.python if launcher else None,
        "source": launcher.source if launcher else None,
    }
    if launcher is not None:
        version = vol3_subproc.probe_version(launcher)
        subprocess_block["framework_version"] = list(version) if version else None

    both = (in_process["framework_version"], subprocess_block["framework_version"])
    return {
        "mode_requested": mode,
        "in_process": in_process,
        "subprocess": subprocess_block,
        # ``None`` — not ``True`` — when either side is unknown. "We could not
        # tell" and "they match" are different facts.
        "versions_agree": (
            None if None in both else both[0] == both[1]
        ),
        "launcher": vol3_subproc.launcher_report(
            vol_bin=vol_bin, vol_python=vol_python,
        ),
    }


def _verify_plugin_diagnostics(
    rows: Sequence[Dict[str, Any]],
    *,
    verdict: str,
    counts: Dict[str, Any],
    runtime: Dict[str, Any],
    key_bytes: Optional[bytes],
    include_hits: bool,
    pid: Optional[int],
) -> List[Diagnostic]:
    """Everything qualifying the numbers above, in the order it should be read."""
    diagnostics: List[Diagnostic] = []

    if verdict == VERIFY_NOT_RUN:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_NOT_RUN_CODE,
            message=(
                f"No dump was verified: {counts['dumps_unsupported']} could not "
                f"be addressed by the requested runtime and "
                f"{counts['dumps_unreadable']} could not be read. This result "
                f"claims NOTHING about the plugin — it is not a zero."
            ),
            severity=Severity.WARNING,
            details={
                "dumps_total": counts["dumps_total"],
                "dumps_unsupported": counts["dumps_unsupported"],
                "dumps_unreadable": counts["dumps_unreadable"],
            },
        ))
    elif verdict == VERIFY_INCONCLUSIVE:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_INCONCLUSIVE_CODE,
            message=(
                "The plugin fired nowhere, but every zero came off a run that "
                "covered 0 bytes, so the zeros are UNPROVEN. Do not read this "
                "as 'the plugin does not fire here'."
            ),
            severity=Severity.WARNING,
            details={"dumps_zero_bytes": counts["dumps_zero_bytes"]},
        ))
    elif verdict == VERIFY_NO_HIT:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_NO_HIT_CODE,
            message=(
                f"The plugin ran end to end over "
                f"{counts['dumps_verified']} dump(s) and fired on none of "
                f"them. This zero is MEASURED."
            ),
            severity=Severity.INFO,
            details={"dumps_verified": counts["dumps_verified"]},
        ))
    elif counts["dumps_verified"] and counts["dumps_hit"] < counts["dumps_verified"]:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_PARTIAL_CODE,
            message=(
                f"Fired on {counts['dumps_hit']} of "
                f"{counts['dumps_verified']} verified dump(s). Partial "
                f"survival is the normal shape of a real key across a process "
                f"lifecycle; the silent dumps are evidence, not a shortfall."
            ),
            severity=Severity.INFO,
            details={
                "dumps_hit": counts["dumps_hit"],
                "dumps_verified": counts["dumps_verified"],
            },
        ))

    unsupported = [r for r in rows if r["status"] == VERIFY_UNSUPPORTED]
    if unsupported:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_UNSUPPORTED_CODE,
            message=(
                f"{len(unsupported)} dump(s) were REFUSED by the requested "
                f"runtime rather than reported as zero: "
                + "; ".join(f"{r['name']}: {r['detail']}" for r in unsupported[:3])
                + ("; ..." if len(unsupported) > 3 else "")
            ),
            severity=Severity.WARNING,
            details={"dumps": [r["name"] for r in unsupported]},
        ))

    unreadable = [r for r in rows if r["status"] == VERIFY_UNREADABLE]
    if unreadable:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_UNREADABLE_CODE,
            message=(
                f"{len(unreadable)} dump(s) could not be read: "
                + "; ".join(f"{r['name']}: {r['detail']}" for r in unreadable[:3])
                + ("; ..." if len(unreadable) > 3 else "")
            ),
            severity=Severity.WARNING,
            details={"dumps": [r["name"] for r in unreadable]},
        ))

    if counts["dumps_zero_bytes"]:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_ZERO_BYTES_CODE,
            message=(
                f"{counts['dumps_zero_bytes']} verified dump(s) presented 0 "
                f"bytes to the plugin. Their zeros prove nothing — check the "
                f"view, and whether an encrypted container was unlocked."
            ),
            severity=Severity.WARNING,
            details={"dumps_zero_bytes": counts["dumps_zero_bytes"]},
        ))

    if runtime["versions_agree"] is False:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_VERSION_SKEW_CODE,
            message=(
                "The two runtimes resolve DIFFERENT Volatility3 versions: "
                f"in-process "
                f"{'.'.join(map(str, runtime['in_process']['framework_version']))}"
                f" vs launcher "
                f"{'.'.join(map(str, runtime['subprocess']['framework_version']))}"
                f" ({runtime['subprocess']['launcher']}). Each row's "
                f"framework_version says which one answered it."
            ),
            severity=Severity.INFO,
            details={
                "in_process": runtime["in_process"]["framework_version"],
                "subprocess": runtime["subprocess"]["framework_version"],
            },
        ))

    if key_bytes is not None and counts["dumps_verified"]:
        missing = [
            r["name"] for r in rows
            if r["status"] == VERIFY_VERIFIED and r["run"]["key_recovered"] is False
        ]
        if missing:
            diagnostics.append(Diagnostic(
                code=VERIFY_PLUGIN_KEY_MISSING_CODE,
                message=(
                    f"The supplied key was NOT among the plugin's own output on "
                    f"{len(missing)} verified dump(s) ({', '.join(missing[:4])}"
                    + (", ..." if len(missing) > 4 else "")
                    + "). On a dump that does hold the key this is the "
                      "strongest failure this harness reports."
                ),
                severity=Severity.WARNING,
                details={"dumps": missing},
            ))

    capped = [
        r["name"] for r in rows
        if r["status"] == VERIFY_VERIFIED and r["run"]["hits_capped"]
    ]
    if capped:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_HITS_CAPPED_CODE,
            message=(
                f"The hit list stopped at max_hits on {len(capped)} dump(s) "
                f"({', '.join(capped[:4])}"
                + (", ..." if len(capped) > 4 else "")
                + "). match_count is still the honest total, but "
                  "expected_offset_reported and key_recovered are computed over "
                  "the RETAINED hits and may be false negatives."
            ),
            severity=Severity.WARNING,
            details={"dumps": capped},
        ))

    if not include_hits:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_COUNT_ONLY_CODE,
            message=(
                "COUNT-ONLY: every per-hit list was omitted and every count and "
                "flag retained. Nothing bounds the RUN — the plugin still finds "
                "every hit — only the payload."
            ),
            severity=Severity.INFO,
            details={"hits_total": counts["hits_total"]},
        ))

    if pid is not None:
        diagnostics.append(Diagnostic(
            code=VERIFY_PLUGIN_PID_UNPROVEN_CODE,
            message=(
                f"pid={pid} was passed through to the plugin but is UNPROVEN "
                f"here. --pid needs a kernel image plus a matching ISF so the "
                f"OS PsList can hand back a process layer; a flat process dump "
                f"has neither, and the emitted plugin then logs a warning and "
                f"scans the whole layer anyway. Treat the rows as unrestricted."
            ),
            severity=Severity.WARNING,
            details={"pid": pid},
        ))

    return diagnostics


def verify_vol3_plugin(
    *,
    dump_paths: Sequence[str],
    plugin_path: Optional[str] = None,
    plugin_source: Optional[str] = None,
    mode: str = VOL3_MODE_AUTO,
    view: Optional[str] = None,
    expected_offset: Optional[int] = None,
    key_hex: Optional[str] = None,
    pid: Optional[int] = None,
    vol_bin: Optional[str] = None,
    vol_python: Optional[str] = None,
    timeout_s: int = VOL3_SUBPROC_TIMEOUT_S,
    max_hits: int = VOL3_MAX_HITS,
    include_hits: bool = DEFAULT_INCLUDE_HITS,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """RUN a MemDiver-emitted Volatility3 plugin over N dumps, and say who ran it.

    The single implementation behind the CLI ``verify-plugin`` command, the HTTP
    ``POST /api/scan/verify-plugin`` route, the MCP ``verify_vol3_plugin`` tool
    and ``memdiver.services.verify_vol3_plugin``.

    This is the Volatility3 half of what :func:`scan_yara_rule` did for YARA,
    and it exists because "the suite is green" was never evidence about an
    emitted plugin: for most of this repo's life such a plugin was checked only
    by ``ast.parse`` and substring assertions over its generated text, so one
    that could not be imported passed everything. Both engine modules that fix
    that — :mod:`engine.vol3_verify` (in-process) and
    :mod:`engine.vol3_subproc` (a real ``vol`` launcher) — were reachable from
    no surface at all until this producer.

    **The two runtimes answer different questions**, which is why *mode*
    defaults to ``"auto"`` rather than to either one:

    * ``"in_process"`` execs the plugin's source, constructs it through
      Volatility3's own ``PluginInterface.__init__`` (running the real
      ``unsatisfied()`` requirement gate) and scans bytes MemDiver projected.
      It is the only runtime that can address a container: it can be handed the
      ``.msl``'s ``vas`` view directly.
    * ``"subprocess"`` runs ``vol -p <dir> -f <dump> <module>.<Class>`` against
      whichever Volatility3 the operator points at — the way a user actually
      runs a plugin, and frequently a different framework version from
      MemDiver's own.
    * ``"auto"`` prefers IN-PROCESS and falls back to the launcher.

    Point *vol_bin* / *vol_python* at a specific launcher and interpreter. They
    are first-class parameters, not just the :data:`engine.vol3_subproc.VOL3_BIN_ENV`
    / ``VOL3_PYTHON_ENV`` env vars, and they BEAT them — an environment variable
    is not a channel an HTTP body or an MCP tool call has, so env-only
    configuration would leave "let me use my own vol.py" reachable from the
    shell alone.

    Args:
        dump_paths: The dumps to run the plugin over. Rows come back in THIS
            order.
        plugin_path: A ``.py`` plugin on disk. Mutually exclusive with
            *plugin_source*, with no precedence.
        plugin_source: The plugin's Python TEXT — e.g. the ``content`` field
            ``export_key_pattern(fmt="vol3")`` just returned. In subprocess
            mode it is written to a temporary module, because ``vol`` addresses
            a plugin by ``-p <dir>`` plus ``<module>.<Class>``.
        mode: One of :data:`VOL3_MODES`.
        view: Byte view to project for the IN-PROCESS runtime. ``None`` keeps
            each format's own default (``"raw"`` for raw dumps, ``"vas"`` for
            ``.msl``) — the same resolution :func:`scan_yara_rule` applies, read
            from the same single declaration. Ignored in subprocess mode, where
            ``vol`` maps the file itself; see the ``"unsupported"`` status.
        expected_offset: A byte position the key is known to occupy. Membership
            is EXACT, with no tolerance: the failure worth catching is "a hit 64
            bytes from the real key", and a tolerance would score that as a near
            miss.
        key_hex: The secret's bytes, to assert the plugin handed the KEY back
            rather than merely fired near it (``engine.vol3_verify`` calls that
            claim ``verify_key_recovered``). Accepts ``"aa bb cc"`` and
            ``"0xaabbcc"``, exactly as the byte-search box does.
        pid: Passed through to the plugin's ``--pid``. **Explicitly unproven.**
            Narrowing needs a kernel image plus a matching ISF so the OS
            ``PsList`` can return a process layer; neither this repo nor the
            machine it was developed on has one, so nothing here demonstrates
            that the rows are restricted to that process — and the emitted
            plugin itself logs a warning and scans the whole layer when the
            kernel requirement is unfilled. A diagnostic says so on every run
            that passes one.
        vol_bin / vol_python: The launcher and the interpreter that owns its
            Volatility3. Both beat the env vars.
        timeout_s: Wall-clock ceiling for ONE subprocess run.
        max_hits: Hits RETAINED per dump; ``match_count`` is always the honest
            total and ``hits_capped`` says when the cap bit.
        include_hits: Whether each verified row carries its per-hit LIST.
            ``False`` is the count-only census: every count and flag, none of
            the lists. It bounds the PAYLOAD, not the run.
        key_file / passphrase / kem_key_file / key_material: Decryption
            material for encrypted ``.msl`` containers.
        on_source: Called with each freshly opened source before anything is
            read from it; runs AFTER the locked-container guard below.

    Returns:
        A bare dict carrying ``verdict``, the ``intake``, the ``plugin``
        identity, the ``runtime`` block (BOTH runtimes' availability and
        RESOLVED framework versions, plus the launcher's path, cwd and
        interpreter), the ``caps`` the run used, ``counts``, one row per dump in
        the SUPPLIED order, and ``diagnostics``.

        Read ``verdict`` before any count — only ``"no_hit"`` is an absence
        (see :data:`VERIFY_PLUGIN_VERDICTS`) — and read each row's ``status``
        before its ``run``, which is ``None`` on every row that did not run.

    Raises:
        CapabilityError: INVALID_INPUT for zero or both plugin forms, for an
            unknown *mode*, for a bad *key_hex*, and for the emitted plugin's
            own structural faults (no ``PluginInterface`` subclass, several of
            them, no ``_required_framework_version``, a ``TreeGrid`` missing
            columns — all raised by :mod:`engine.vol3_verify`); PRECONDITION for
            an empty ``dump_paths``; UNSUPPORTED when the requested runtime does
            not exist. That last one is CLASS 1, not class 2: ``volatility3`` is
            an optional extra (``memdiver[vol]``), so its absence is a forgotten
            install option rather than a broken environment, and the message
            names the remedy. When NEITHER runtime is available the single
            refusal names BOTH remedies.
        FileNotFoundServiceError: when a supplied dump or ``plugin_path`` does
            not exist. Checked up front, so a typo is reported before N dumps
            are opened.
        EncryptedDumpLockedError: for a locked encrypted container, in BOTH
            modes. Non-negotiable: a locked ``.msl`` reads back EMPTY rather
            than failing, so without the guard both paths would report a
            confident zero over bytes nobody decrypted — the silent false
            negative ``test_g9_producers_surface_locked_dump`` exists to
            prevent. The subprocess path opens the container purely for this
            guard (and to learn its format) before handing ``vol`` the path.
    """
    # Function-local, the repo-wide idiom: the ``app`` layer must not pull the
    # engine's compute at module import time. Only the keyword DEFAULTS resolve
    # at module scope. ``_default_view`` is imported from the YARA scanner ON
    # PURPOSE rather than re-derived here — it reads each source's own declared
    # default off its ``size_for`` signature, and that single declaration is
    # what keeps the two producers from disagreeing about which view an
    # ``.msl`` gets when the caller names none.
    from memdiver.engine import vol3_subproc
    from memdiver.engine.key_location import ELAPSED_PRECISION
    from memdiver.engine.vol3_verify import (
        HAS_VOLATILITY3,
        _require_volatility3,
        anchor_stats,
    )
    from memdiver.engine.yara_scan import _default_view

    if mode not in VOL3_MODES:
        raise CapabilityError(
            f"unknown mode {mode!r}; expected one of "
            + ", ".join(repr(m) for m in VOL3_MODES),
            category=ErrorCategory.INVALID_INPUT,
        )

    intake, source_text, resolved_plugin_path = _verify_plugin_source(
        plugin_path, plugin_source)

    paths = [Path(p).expanduser() for p in dump_paths]
    if not paths:
        raise CapabilityError(
            "Need at least 1 dump to verify against, got 0",
            category=ErrorCategory.PRECONDITION,
        )
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")

    key_bytes = _needle_from_key_hex(key_hex) if key_hex else None
    runtime = _verify_plugin_runtime(
        mode=mode, vol_bin=vol_bin, vol_python=vol_python)
    in_process_ok = bool(HAS_VOLATILITY3)
    launcher_ok = bool(runtime["subprocess"]["available"])

    # The runtime gate, once, before any dump is opened. ``mode="in_process"``
    # defers to ``engine.vol3_verify``'s own UNSUPPORTED message rather than
    # inventing a second one; the AUTO branch is the only place that has to
    # compose a refusal, because it is the only request that had two ways to be
    # satisfied and neither worked.
    if mode == VOL3_MODE_IN_PROCESS:
        _require_volatility3()
    elif mode == VOL3_MODE_SUBPROCESS and not launcher_ok:
        raise CapabilityError(
            f"mode='subprocess' needs a real Volatility3 launcher: "
            f"{runtime['launcher']}",
            category=ErrorCategory.UNSUPPORTED,
        )
    elif mode == VOL3_MODE_AUTO and not (in_process_ok or launcher_ok):
        from memdiver.engine.vol3_verify import VOL3_MISSING

        raise CapabilityError(
            f"No Volatility3 runtime is available, so the emitted plugin "
            f"cannot be run either way. Either install the in-process extra "
            f"({VOL3_MISSING}) OR point MemDiver at an existing launcher "
            f"(set {vol3_subproc.VOL3_BIN_ENV} or pass vol_bin=; a .py "
            f"launcher also wants {vol3_subproc.VOL3_PYTHON_ENV} / "
            f"vol_python=). Currently: {runtime['launcher']}",
            category=ErrorCategory.UNSUPPORTED,
        )

    window_length = _verify_plugin_window_length(source_text)
    anchor_bytes, anchor_distinct = anchor_stats(source_text)
    plugin_class = _verify_plugin_class_name(source_text)
    # Everything the two per-dump runners need that is the same for every dump,
    # bundled once. A NamedTuple rather than twelve repeated keywords: the two
    # runners have to shape their rows IDENTICALLY, and the surest way to keep
    # them doing that is for them to be handed the same object.
    shape = _VerifyShape(
        plugin_class=plugin_class,
        window_length=window_length,
        anchor_bytes=anchor_bytes,
        anchor_distinct=anchor_distinct,
        expected_offset=expected_offset,
        key_bytes=key_bytes,
        pid=pid,
        max_hits=max_hits,
        include_hits=include_hits,
    )
    launcher = vol3_subproc.resolve_launcher(vol_bin=vol_bin, vol_python=vol_python)

    def _observe(source: Any) -> None:
        # FIRST, before a single byte is read, in BOTH modes. A locked
        # encrypted dump reads back EMPTY instead of raising, so this is the
        # difference between "we could not open your container" and N confident
        # zero-hit rows over bytes nobody decrypted.
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    started = time.perf_counter()
    rows: List[Dict[str, Any]] = []

    with ExitStack() as stack:
        # The temp module is created ONCE and only when a launcher run actually
        # needs it, because ``vol`` addresses a plugin as ``-p <dir>`` plus
        # ``<module>.<Class>`` and so cannot be handed source text.
        subprocess_plugin: Dict[str, Optional[Path]] = {"path": resolved_plugin_path}

        def _plugin_file() -> Path:
            if subprocess_plugin["path"] is None:
                directory = Path(stack.enter_context(
                    tempfile.TemporaryDirectory(prefix="memdiver_vol3_")))
                written = directory / f"{_verify_plugin_module_stem(source_text)}.py"
                written.write_text(source_text)
                subprocess_plugin["path"] = written
            return subprocess_plugin["path"]

        for path in paths:
            row_mode = (
                mode if mode != VOL3_MODE_AUTO
                else (VOL3_MODE_IN_PROCESS if in_process_ok else VOL3_MODE_SUBPROCESS)
            )
            try:
                with open_dump_source(str(path), km) as source:
                    _observe(source)
                    fmt = getattr(source, "format_name", None)
                    resolved_view = (
                        view if view is not None else _default_view(source))
                    if row_mode == VOL3_MODE_SUBPROCESS and not (
                        fmt == "raw" and resolved_view == "raw"
                    ):
                        # MEASURED, not theoretical. ``vol`` gets a bare file
                        # path and never goes through MemDiver's container
                        # layer, so on the ground-truth ``.msl`` it reports the
                        # key at 371752 where every MemDiver coordinate says
                        # 370672 — skewed by the container's header size
                        # (1080 B for that import; not a constant). That is a
                        # confident WRONG offset, which is worse than a zero and
                        # far worse than a refusal, so refuse.
                        rows.append(_verify_plugin_row(
                            path,
                            status=VERIFY_UNSUPPORTED,
                            detail=(
                                f"mode='subprocess' hands `vol` the file path, "
                                f"so it would scan the {fmt!r} CONTAINER rather "
                                f"than the {resolved_view!r} view — measured as "
                                f"an offset skew of the container's header "
                                f"size (measured 1080 bytes on the "
                                f"ground-truth .msl). "
                                f"Use mode='in_process', which projects the "
                                f"view before scanning."
                            ),
                        ))
                        continue
                    if row_mode == VOL3_MODE_IN_PROCESS:
                        row = _verify_in_process(
                            source,
                            source_text=source_text,
                            path=path,
                            view=resolved_view,
                            flat_file=(fmt == "raw" and resolved_view == "raw"),
                            shape=shape,
                        )
                    else:
                        row = _verify_subprocess(
                            path=path,
                            plugin_file=_plugin_file(),
                            launcher=launcher,
                            framework_version=(
                                runtime["subprocess"]["framework_version"]),
                            layer_bytes=source.size_for(resolved_view),
                            timeout_s=timeout_s,
                            shape=shape,
                        )
            except (OSError, ValueError, RuntimeError) as exc:
                # NARROW ON PURPOSE, exactly as ``scan_yara_rule``'s own handler
                # is. ``EncryptedDumpLockedError`` is a ``CapabilityError`` and
                # is none of these, so it propagates straight through —
                # widening to ``Exception`` would silently convert a forgotten
                # key into N clean runs. ``RuntimeError`` is in the tuple
                # because that is what ``vol3_subproc.run_plugin`` raises for a
                # non-zero launcher exit -- degraded per-dump rather than
                # propagated, so one bad dump cannot abort a corpus sweep.
                #
                # Stated rather than hidden: a plugin that is broken for EVERY
                # dump therefore comes back as N ``"unreadable"`` rows instead
                # of one request-level error, because out-of-process there is no
                # way to tell "this dump" from "this plugin" -- only the
                # launcher's exit code. Each row's ``detail`` carries ``vol``'s
                # own stderr, and the unreadable diagnostic surfaces it, so the
                # cause is legible; the in-process runtime raises properly
                # (``load_plugin_class`` refuses a bad plugin up front), which
                # is another reason ``mode="auto"`` prefers it.
                logger.warning(
                    "%s: could not be verified (%s); claiming nothing about "
                    "this dump.", path, exc)
                rows.append(_verify_plugin_row(
                    path, status=VERIFY_UNREADABLE, detail=str(exc)))
                continue
            rows.append(row)

    verified = [r for r in rows if r["status"] == VERIFY_VERIFIED]
    hit = [r for r in verified if r["run"]["match_count"]]
    zero = [r for r in verified if not r["run"]["match_count"]]
    proven_zero = [r for r in zero if not _verify_row_degraded(r["run"])]
    unproven_zero = [r for r in zero if _verify_row_degraded(r["run"])]

    counts = {
        "dumps_total": len(rows),
        "dumps_verified": len(verified),
        "dumps_unreadable": sum(
            1 for r in rows if r["status"] == VERIFY_UNREADABLE),
        "dumps_unsupported": sum(
            1 for r in rows if r["status"] == VERIFY_UNSUPPORTED),
        "dumps_hit": len(hit),
        "dumps_no_hit": len(proven_zero),
        "dumps_inconclusive": len(unproven_zero),
        # Equal to ``dumps_inconclusive`` TODAY, and kept as its own key
        # deliberately rather than deduplicated. It names the CAUSE where the
        # other names the consequence: a zero-byte layer is currently the only
        # way a verified row can be degraded (there is no per-chunk timeout
        # here, which is what makes ``scan_yara_rule``'s two counts diverge),
        # so a reader must not have to infer "no bytes were compared" from a
        # verdict word. Add a second degradation channel and the two separate
        # on their own instead of one of them silently becoming wrong.
        "dumps_zero_bytes": len(unproven_zero),
        "dumps_hits_capped": sum(1 for r in verified if r["run"]["hits_capped"]),
        # NOT a floor: each row's ``match_count`` is the honest total even when
        # its LIST was capped, so this is a true census. ``hits_retained`` is
        # the capped one, and the two differ exactly when a cap bit.
        "hits_total": sum(r["run"]["match_count"] for r in verified),
        "hits_retained": sum(r["run"]["hits_retained"] for r in verified),
        "bytes_scanned": sum(r["run"]["layer_bytes"] for r in verified),
        # ``None`` when no key was supplied; otherwise how many verified dumps
        # handed the key's exact bytes back.
        "dumps_key_recovered": (
            None if key_bytes is None
            else sum(1 for r in verified if r["run"]["key_recovered"])
        ),
        "dumps_expected_offset_reported": (
            None if expected_offset is None
            else sum(
                1 for r in verified if r["run"]["expected_offset_reported"])
        ),
    }

    if hit:
        verdict = VERIFY_HIT
    elif proven_zero and not unproven_zero:
        verdict = VERIFY_NO_HIT
    elif verified:
        verdict = VERIFY_INCONCLUSIVE
    else:
        verdict = VERIFY_NOT_RUN

    return {
        "verdict": verdict,
        "intake": intake,
        "plugin": {
            "class_name": plugin_class,
            "path": str(resolved_plugin_path) if resolved_plugin_path else None,
            "window_length": window_length,
            "anchor_bytes": anchor_bytes,
            "anchor_distinct_bytes": anchor_distinct,
        },
        "runtime": runtime,
        "caps": {
            "mode": mode,
            "view": view,
            "max_hits": max_hits,
            "timeout_s": timeout_s,
            "pid": pid,
        },
        "counts": counts,
        "dumps": rows,
        "elapsed_s": round(time.perf_counter() - started, ELAPSED_PRECISION),
        "diagnostics": [
            d.to_dict() for d in _verify_plugin_diagnostics(
                rows,
                verdict=verdict,
                counts=counts,
                runtime=runtime,
                key_bytes=key_bytes,
                include_hits=include_hits,
                pid=pid,
            )
        ],
    }
