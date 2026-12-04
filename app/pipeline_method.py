"""Choose a reduction method for a pipeline run.

A run names its method (``positional``, ``windows_heap``, ``go_heap``,
``scudo``) or leaves it to this module (``auto``, the default on every
surface). An explicit method always wins. Left to ``auto``, in this order:

* a cohort of Windows ``.msl`` dumps whose segment / NT heap parses with at
  least one allocated block -> ``windows_heap`` (heaps of separately started
  processes do not co-locate);
* a cohort whose reference dump has a validated Go heap AND readable Go
  runtime metadata (module data), every other dump being a native ``.msl`` of
  the same OS with a Go arena mapping -> ``go_heap`` (the reason says so when
  every dump also names a Scudo primary mapping: ``scudo`` pairs those chunks);
* a cohort of native, readable (plaintext or decrypted) ``.msl`` dumps of one
  OS that each name a writable ``[anon:scudo:primary]`` mapping, whose
  reference heap is detected as Scudo -- the same gate the Scudo producer
  applies (``tools_pipeline_android._require_scudo``), so ``auto`` never picks
  a ``scudo`` run that then refuses with ``scudo.wrong_allocator`` -> ``scudo``;
* anything else -> ``positional``.

An auto choice never overrides an option the caller set: when any option that
only a positional consensus honours (N-sweep, an explicit escalation, a region
filter, reduce knobs -- ``heap_policy`` included --, or a plugin request) is
given, ``auto`` resolves to ``positional``. A plugin request alone keeps a
detected heap method that has its own plugin emitter (Scudo, template ``auto``). A heap-block method has no
``heap_policy``: L1's automatic ``user_data`` policy
(:mod:`memdiver.app.pipeline.heap_policy_auto`) applies to positional runs only.

Every surface records the outcome as ``method_effective`` / ``method_source``
(``explicit`` | ``auto``) / ``method_reason`` in the run summary
(:data:`METHOD_FIELDS`). ``method_reason`` is an English sentence;
``method_reason_code`` (one of :data:`REASON_CODES`) and
``method_reason_params`` say the same thing structurally, so a surface picks
its own words (the web UI) or its remedy
(:mod:`memdiver.app.pipeline.private_memory_remedy`) from the code instead of
matching the sentence.

Probe cost: one probe per dump (:func:`_dump_probe`), memoized per
``(path, size, mtime)`` so the pre-run suggestion and the run share it. A probe
given key material (an encrypted ``.msl`` cohort) is never memoized: the memo
key would have to carry the secret, and a keyed row must not answer a keyless
probe. Every
Windows dump's heap metadata is parsed (cheap; the block count comes from the
capture table, no block byte is read). A Go heap parse is not cheap (about
0.5 s per gocryptfs dump), so only the reference is parsed -- its spans, Go
version and module data, never the reachability walk --; the others are
checked for a Go arena mapping, and the ``go_heap`` producer refuses
(``goheap.wrong_allocator``) if one of them then has no Go heap. The Scudo
facts are just as cheap on every dump (a mapping name and the AEAD tag status,
no memory read); allocator detection runs on the reference only, in the same
open as its Go parse, and only when it names a Scudo primary mapping and has
no Go heap.
"""

from __future__ import annotations

import copy
import functools
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .pipeline.run_summary import METHOD_FIELDS

__all__ = [
    "METHOD_AUTO", "METHOD_POSITIONAL", "METHOD_WINDOWS_HEAP", "METHOD_GO_HEAP",
    "METHOD_SCUDO", "SOURCE_EXPLICIT", "SOURCE_AUTO", "METHOD_FIELDS", "AUTO_METHODS",
    "POSITIONAL_OPTIONS_REASON", "REASON_CODES",
    "REASON_REQUESTED", "REASON_POSITIONAL_OPTIONS", "REASON_TOO_FEW_DUMPS",
    "REASON_NOT_MSL", "REASON_ENCRYPTED", "REASON_NO_HEAP_FITS",
    "REASON_WINDOWS_HEAP", "REASON_WINDOWS_MIXED_COHORT", "REASON_GO_HEAP",
    "REASON_GO_HEAP_ALSO_SCUDO", "REASON_GO_NO_RUNTIME_METADATA",
    "REASON_GO_MIXED_COHORT", "REASON_SCUDO", "REASON_SCUDO_NOT_DETECTED",
    "REASON_SCUDO_MIXED_COHORT",
    "detect_heap_method", "detect_pipeline_method", "resolve_pipeline_method",
    "explicit_method_record", "auto_method_record", "recorded_method_fields",
    "with_method_record",
    "clear_probe_cache",
]

METHOD_AUTO = "auto"
METHOD_POSITIONAL = "positional"
METHOD_WINDOWS_HEAP = "windows_heap"
METHOD_GO_HEAP = "go_heap"
METHOD_SCUDO = "scudo"
#: The methods ``auto`` may resolve to.
AUTO_METHODS = (METHOD_POSITIONAL, METHOD_WINDOWS_HEAP, METHOD_GO_HEAP, METHOD_SCUDO)

SOURCE_EXPLICIT = "explicit"
SOURCE_AUTO = "auto"

#: How an ``auto`` record's reason starts when a positional-only option forced
#: ``positional``; the option names follow, comma-separated.
POSITIONAL_OPTIONS_REASON = "positional-only option(s) given: "

# ``method_reason_code`` values: stable, like the refusal codes. The params each
# one carries (``method_reason_params``) are listed beside it and named in its
# :data:`_REASON_TEXT` sentence; a dump is named by its file name, ``offenders``
# lists the file names of the dumps that do not fit.

#: The caller named the method. ``{}``.
REASON_REQUESTED = "method.requested"
#: ``auto`` -> positional: a positional-only option was set. ``{"options": [...]}``.
REASON_POSITIONAL_OPTIONS = "method.positional_options"
#: ``auto`` -> positional: fewer than two dumps. ``{"count"}``.
REASON_TOO_FEW_DUMPS = "method.too_few_dumps"
#: ``auto`` -> positional: the reference is no native ``.msl``. ``{"dump"}``.
REASON_NOT_MSL = "method.not_msl"
#: ``auto`` -> positional: the reference is encrypted. ``{"dump", "tag_status"}``.
REASON_ENCRYPTED = "method.encrypted"
#: ``auto`` -> positional: no heap method's allocator in the reference. ``{"dump"}``.
REASON_NO_HEAP_FITS = "method.no_heap_fits"
#: ``auto`` -> windows_heap. ``{"heap_kinds": [...]}``.
REASON_WINDOWS_HEAP = "method.windows_heap"
#: ``auto`` -> positional: not every dump is a parsed Windows ``.msl``. ``{"offenders"}``.
REASON_WINDOWS_MIXED_COHORT = "method.windows_mixed_cohort"
#: ``auto`` -> go_heap. ``{"go_version"}``.
REASON_GO_HEAP = "method.go_heap"
#: ``auto`` -> go_heap, every dump also naming a Scudo heap. ``{"go_version"}``.
REASON_GO_HEAP_ALSO_SCUDO = "method.go_heap_also_scudo"
#: ``auto`` -> positional: Go heap without readable runtime metadata. ``{"dump"}``.
REASON_GO_NO_RUNTIME_METADATA = "method.go_no_runtime_metadata"
#: ``auto`` -> positional: not every dump is a Go ``.msl``. ``{"offenders"}``.
REASON_GO_MIXED_COHORT = "method.go_mixed_cohort"
#: ``auto`` -> scudo. ``{"os"}``.
REASON_SCUDO = "method.scudo"
#: ``auto`` -> positional: Scudo-named reference detected as another allocator.
#: ``{"dump", "detected"}`` (``detected`` ``None`` when unknown).
REASON_SCUDO_NOT_DETECTED = "method.scudo_not_detected"
#: ``auto`` -> positional: not every dump is a readable Scudo ``.msl``. ``{"offenders"}``.
REASON_SCUDO_MIXED_COHORT = "method.scudo_mixed_cohort"

#: Every ``method_reason_code``.
REASON_CODES = (
    REASON_REQUESTED, REASON_POSITIONAL_OPTIONS, REASON_TOO_FEW_DUMPS, REASON_NOT_MSL,
    REASON_ENCRYPTED, REASON_NO_HEAP_FITS, REASON_WINDOWS_HEAP,
    REASON_WINDOWS_MIXED_COHORT, REASON_GO_HEAP, REASON_GO_HEAP_ALSO_SCUDO,
    REASON_GO_NO_RUNTIME_METADATA, REASON_GO_MIXED_COHORT, REASON_SCUDO,
    REASON_SCUDO_NOT_DETECTED, REASON_SCUDO_MIXED_COHORT,
)


_GO_HEAP_TEXT = ("every dump is a Go process slice ({go_version}, runtime metadata "
                 "read); Go heaps of separate processes do not co-locate, so slots "
                 "are paired by span")

#: Each code's English ``method_reason``, formatted with its params
#: (:func:`_reason_text`). The web UI words its own sentence from the code.
_REASON_TEXT: Dict[str, str] = {
    REASON_REQUESTED: "requested",
    REASON_POSITIONAL_OPTIONS: POSITIONAL_OPTIONS_REASON + "{options}",
    REASON_TOO_FEW_DUMPS: "a heap method needs at least two dumps",
    REASON_NOT_MSL: "{dump} is not a native .msl; the heap methods read .msl dumps only",
    REASON_ENCRYPTED: ("{dump} is encrypted ({tag_status}) and auto cannot read it; give "
                       "its key material (key_file / passphrase / kem_key_file) or name "
                       "the method explicitly"),
    REASON_NO_HEAP_FITS: ("{dump} is neither a Windows .msl with a parsed heap, a Go "
                          "process with a validated heap nor a Scudo process with a "
                          "named [anon:scudo:primary] mapping"),
    REASON_WINDOWS_HEAP: ("every dump is a Windows process slice with a parsed "
                          "{heap_kinds} heap; heaps of separate processes do not "
                          "co-locate, so blocks are paired by signature"),
    REASON_WINDOWS_MIXED_COHORT: ("not every dump is a Windows .msl with a parsed "
                                  "segment / NT heap: {offenders}"),
    REASON_GO_HEAP: _GO_HEAP_TEXT,
    REASON_GO_HEAP_ALSO_SCUDO: (_GO_HEAP_TEXT + " (also a Scudo heap; `--method scudo` "
                                "pairs Scudo chunks)"),
    REASON_GO_NO_RUNTIME_METADATA: ("{dump} has a Go heap but its runtime metadata "
                                    "(module data) could not be read"),
    REASON_GO_MIXED_COHORT: "not every dump is a Go process .msl: {offenders}",
    REASON_SCUDO: ("every dump is a Scudo process slice ({os}, named "
                   "[anon:scudo:primary] mapping, reference heap detected as Scudo); "
                   "Scudo heaps of separate processes do not co-locate, so chunks are "
                   "paired by signature"),
    REASON_SCUDO_NOT_DETECTED: ("{dump} names a Scudo primary mapping but its heap was "
                                "detected as {detected}, not Scudo"),
    REASON_SCUDO_MIXED_COHORT: ("not every dump is a readable Scudo process .msl with a "
                                "named [anon:scudo:primary] mapping: {offenders}"),
}

#: How a list param joins in a sentence (default ``", "``).
_LIST_SEPARATORS = {"heap_kinds": " + "}


def _reason_text(code: str, params: Mapping[str, Any]) -> str:
    """*code*'s English sentence: lists joined, an unknown (``None``) value ``unknown``."""
    def word(name: str, value: Any) -> str:
        if isinstance(value, (list, tuple)):
            return _LIST_SEPARATORS.get(name, ", ").join(map(str, value))
        return "unknown" if value is None else str(value)

    if code == REASON_ENCRYPTED and params.get("backend_hint"):
        return f'{params["dump"]}: {params["backend_hint"]}'
    return _REASON_TEXT[code].format(**{k: word(k, v) for k, v in params.items()})


def _choice(method: str, code: str, dumps: Sequence[Dict[str, Any]],
            **params: Any) -> Dict[str, Any]:
    """A detector result: the method, *code* with its params and the English reason."""
    return {"method": method, "reason": _reason_text(code, params), "reason_code": code,
            "reason_params": params, "dumps": list(dumps)}


def clear_probe_cache() -> None:
    """Forget every memoized dump probe."""
    _probe_cached.cache_clear()


class _ProbeFailed(Exception):
    """A probe row carrying ``error``: raised so :func:`_probe_cached` never stores it."""

    def __init__(self, row: Dict[str, Any]) -> None:
        super().__init__(row.get("error"))
        self.row = row


@functools.lru_cache(maxsize=64)
def _probe_cached(resolved: str, size: int, mtime_ns: int, full: bool) -> Dict[str, Any]:
    """:func:`_probe_dump` of *resolved*, keyed by its size and mtime (never mutated).

    A failed probe (a row with ``error``) is raised as :class:`_ProbeFailed`:
    ``lru_cache`` keeps no exception, so a transient failure is probed again.
    """
    del size, mtime_ns  # part of the key only: a rewritten dump is a new entry
    row = _probe_dump(resolved, full=full)
    if "error" in row:
        raise _ProbeFailed(row)
    return row


def _dump_probe(path: str, *, full: bool,
                key_material: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """:func:`_probe_dump`, memoized per ``(path, size, mtime)``.

    A changed size or mtime is a new key, so a rewritten dump is probed again;
    a dump that cannot be stat'ed is probed every time. The returned row is the
    caller's own copy, naming *path* as given. A failed probe is not memoized,
    and neither is a probe with *key_material* (``open_dump`` keywords): it is
    probed every time, so no secret ever reaches the memo.
    """
    if key_material and any(v is not None for v in key_material.values()):
        return _probe_dump(path, full=full, key_material=key_material)
    try:
        resolved = Path(path).expanduser().resolve()
        stat = os.stat(resolved)
    except (OSError, RuntimeError):
        return _probe_dump(path, full=full)
    try:
        cached = _probe_cached(str(resolved), stat.st_size, stat.st_mtime_ns, full)
    except _ProbeFailed as failed:
        cached = failed.row
    row = copy.deepcopy(cached)
    row["path"] = path
    return row


def _probe_dump(path: str, *, full: bool,
                key_material: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """One dump's heap facts; *full* (the reference) also parses its heap.

    *key_material* (``open_dump`` keywords) decrypts an encrypted ``.msl``, so
    its tag status is ``valid`` and its heap is probed like a plaintext one.

    A Windows ``.msl``: its heap kinds and allocated-block count
    (:func:`_windows_facts`). Every other ``.msl``: AEAD tag status, Go arena
    hint and Scudo primary mapping (no memory read); *full* adds the Go heap
    parse and its runtime metadata and, for a Scudo-named non-Go reference,
    allocator detection.
    """
    from memdiver.core.dump_source import open_dump
    from memdiver.heap.platform import platform_of

    row: Dict[str, Any] = {"path": path, "format": None, "os": None,
                           "allocator": None, "probe": "full" if full else "quick"}
    try:
        with open_dump(Path(path), **dict(key_material or {})) as source:
            row["format"] = getattr(source, "format_name", "") or None
            if row["format"] != "msl":
                return row
            row["tag_status"] = _tag_status(source)
            if getattr(source, "backend_hint", None):
                row["backend_hint"] = source.backend_hint
            row["os"] = platform_of(source).os
            if row["os"] == "windows":
                return _windows_facts(row, source)
            _native_facts(row, source, full)
    except Exception as exc:  # noqa: BLE001 -- a probe must never break a run
        row["error"] = f"{type(exc).__name__}: {exc}"
    return row


def _native_facts(row: Dict[str, Any], source: Any, full: bool) -> None:
    """A non-Windows ``.msl``'s Go and Scudo facts (:func:`_probe_dump`)."""
    from memdiver.heap.allocators.golang import has_go_arena_hint
    from memdiver.heap.allocators.scudo import has_primary_mapping
    from memdiver.heap.registry import DetectContext

    ctx = DetectContext(source)
    row["go_arena"] = has_go_arena_hint(ctx)
    row["scudo_primary"] = has_primary_mapping(ctx)
    if full:
        _go_facts(row, ctx)
        _scudo_facts(row, source)


def _windows_facts(row: Dict[str, Any], source: Any) -> Dict[str, Any]:
    """A Windows ``.msl``'s parsed heap kinds and allocated-block count.

    Heap metadata only: the count comes from the capture table, no block byte
    is read (:func:`memdiver.engine.winheap_block_consensus.scan_blocks`). The
    row carries no ``probe`` key: every Windows dump is probed alike. An
    unreadable (encrypted, no key) dump is not scanned: no block.
    """
    from memdiver.engine.winheap_block_consensus import scan_blocks

    del row["probe"]
    row.update(heap_kinds=[], blocks=0)
    if not _readable(row):
        return row
    try:
        scan = scan_blocks(source)
    except Exception as exc:  # noqa: BLE001 -- a probe must never break a run
        row["error"] = f"{type(exc).__name__}: {exc}"
        return row
    row.update(allocator=scan.allocator, heap_kinds=scan.heap_kinds, blocks=scan.blocks)
    return row


def _tag_status(source: Any) -> str:
    from memdiver.msl.enums import TagStatus

    return getattr(source, "tag_status", TagStatus.NOT_ENCRYPTED).value


def _readable(row: Dict[str, Any]) -> bool:
    """Plaintext or decrypted (:attr:`~memdiver.msl.enums.TagStatus.readable`)."""
    from memdiver.msl.enums import TagStatus

    return TagStatus(row.get("tag_status", TagStatus.NOT_ENCRYPTED.value)).readable


def _go_facts(row: Dict[str, Any], ctx: Any) -> None:
    """The reference's validated Go heap and runtime metadata (about 0.5 s).

    The spans, the Go version and the module data only: never the
    reachability walk (``build_go_semantics``), which the decision needs not.
    """
    from memdiver.heap.allocators.golang import go_heap_in_context
    from memdiver.heap.allocators.golang_moduledata import find_moduledata

    if not row["go_arena"]:
        return
    heap = go_heap_in_context(ctx)
    row.update(spans=len(heap.spans), go_version=heap.go_version)
    if heap.spans:
        row["allocator"] = "golang"
        module = find_moduledata(ctx.memory, ctx.regions, heap.go_version).module
        row["runtime_metadata"] = module is not None


def _scudo_facts(row: Dict[str, Any], source: Any) -> None:
    """The reference's detected allocator, when Scudo is still in question.

    The Scudo producer's own gate (``_require_scudo``): called through the
    module attribute, so a monkeypatched ``detect_allocator`` steers both.
    """
    from memdiver.heap import detect as heap_detect

    if row["scudo_primary"] and row["allocator"] is None and _readable(row):
        row["detected_allocator"] = heap_detect.detect_allocator(source).best.value


def _windows(dumps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The choice for a Windows ``.msl`` reference: every dump a parsed Windows heap."""
    ready = [d for d in dumps if d["format"] == "msl" and d["os"] == "windows"
             and d["blocks"] > 0]
    if len(ready) == len(dumps):
        kinds = sorted({k for d in dumps for k in d["heap_kinds"]})
        return _choice(METHOD_WINDOWS_HEAP, REASON_WINDOWS_HEAP, dumps, heap_kinds=kinds)
    not_ready = [Path(d["path"]).name for d in dumps if d not in ready]
    return _choice(METHOD_POSITIONAL, REASON_WINDOWS_MIXED_COHORT, dumps,
                   offenders=not_ready)


def _offenders(dumps: Sequence[Dict[str, Any]],
               fits: Callable[[Dict[str, Any]], bool]) -> List[str]:
    """Names of the non-reference dumps that are not a same-OS ``.msl`` that *fits*."""
    reference = dumps[0]
    return [Path(d["path"]).name for d in dumps[1:]
            if not (d["format"] == "msl" and d["os"] == reference["os"] and fits(d))]


def _go(dumps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The choice for a reference with a validated Go heap."""
    reference = dumps[0]
    name = Path(reference["path"]).name
    if not reference.get("runtime_metadata"):
        return _choice(METHOD_POSITIONAL, REASON_GO_NO_RUNTIME_METADATA, dumps, dump=name)
    others = _offenders(dumps, lambda d: bool(d.get("go_arena")))
    if others:
        return _choice(METHOD_POSITIONAL, REASON_GO_MIXED_COHORT, dumps, offenders=others)
    also_scudo = all(d.get("scudo_primary") for d in dumps)
    return _choice(METHOD_GO_HEAP, REASON_GO_HEAP_ALSO_SCUDO if also_scudo else REASON_GO_HEAP,
                   dumps, go_version=reference["go_version"])


def _scudo(dumps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The choice for a readable reference naming a Scudo primary mapping."""
    reference = dumps[0]
    name = Path(reference["path"]).name
    detected = reference.get("detected_allocator")
    others = _offenders(dumps, lambda d: bool(d.get("scudo_primary")) and _readable(d))
    if detected != METHOD_SCUDO:
        return _choice(METHOD_POSITIONAL, REASON_SCUDO_NOT_DETECTED, dumps,
                       dump=name, detected=detected)
    if others:
        return _choice(METHOD_POSITIONAL, REASON_SCUDO_MIXED_COHORT, dumps, offenders=others)
    return _choice(METHOD_SCUDO, REASON_SCUDO, dumps, os=reference["os"])


def _encrypted_choice(dump: str, dumps: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    reference = dumps[0]
    params = {"dump": dump, "tag_status": reference["tag_status"]}
    if reference.get("backend_hint"):
        params["backend_hint"] = reference["backend_hint"]
    return _choice(METHOD_POSITIONAL, REASON_ENCRYPTED, dumps, **params)


def _heap_method(paths: Sequence[str], reference: Dict[str, Any],
                 key_material: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Go heap, then Scudo, then positional for a non-Windows ``.msl`` reference."""
    dumps = [reference] + [_dump_probe(p, full=False, key_material=key_material)
                           for p in paths[1:]]
    name = Path(paths[0]).name
    if not _readable(reference):
        return _encrypted_choice(name, dumps)
    if reference.get("allocator") == "golang":
        return _go(dumps)
    if reference.get("scudo_primary"):
        return _scudo(dumps)
    return _choice(METHOD_POSITIONAL, REASON_NO_HEAP_FITS, dumps, dump=name)


def detect_pipeline_method(dump_paths: Sequence[str], *,
                           key_material: Optional[Mapping[str, Any]] = None,
                           ) -> Dict[str, Any]:
    """``{"method", "reason", "reason_code", "reason_params", "dumps"}``: ``auto``'s pick.

    Read-only; the first dump is the reference. ``dumps`` holds one probe row
    per dump (no bytes). Encrypted dumps probed without *key_material*
    (``open_dump`` keywords) never pick a heap method; with it they are probed
    decrypted (unmemoized, :func:`_dump_probe`). ``reason_code`` is one of
    :data:`REASON_CODES`.
    """
    paths = [str(p) for p in dump_paths]
    if len(paths) < 2:
        return _choice(METHOD_POSITIONAL, REASON_TOO_FEW_DUMPS,
                       [{"path": p} for p in paths], count=len(paths))
    reference = _dump_probe(paths[0], full=True, key_material=key_material)
    if reference["format"] == "msl" and reference["os"] == "windows":
        dumps = [reference] + [_dump_probe(p, full=False, key_material=key_material)
                               for p in paths[1:]]
        if not _readable(reference):
            return _encrypted_choice(Path(paths[0]).name, dumps)
        return _windows(dumps)
    if reference["format"] != "msl":
        name = Path(paths[0]).name
        return _choice(METHOD_POSITIONAL, REASON_NOT_MSL,
                       [reference] + [{"path": p} for p in paths[1:]], dump=name)
    return _heap_method(paths, reference, key_material)


def detect_heap_method(dump_paths: Sequence[str], reference_path: str, *,
                       key_material: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """:func:`detect_pipeline_method` with *reference_path* as the reference.

    For callers whose reference is not necessarily the first dump (a consensus
    session): the reference moves to the front, the other dumps keep their
    order. Returns the same detector result.

    :raises CapabilityError: ``pipeline.reference_not_in_dumps`` when
        *reference_path* is not one of *dump_paths*.
    """
    paths = [str(p) for p in dump_paths]
    wanted = Path(reference_path).expanduser().resolve()
    index = next((i for i, p in enumerate(paths)
                  if Path(p).expanduser().resolve() == wanted), None)
    if index is None:
        raise CapabilityError(
            f"the reference dump {reference_path!r} is not one of the dumps",
            category=ErrorCategory.INVALID_INPUT, code="pipeline.reference_not_in_dumps")
    return detect_pipeline_method([paths[index], *paths[:index], *paths[index + 1:]],
                                  key_material=key_material)


def resolve_pipeline_method(
    requested: Optional[str], dump_paths: Sequence[str], *,
    positional_options: Sequence[str] = (), allowed: Sequence[str] = (),
    key_material: Optional[Mapping[str, Any]] = None,
    plugin_template: Optional[str] = None,
) -> Dict[str, Any]:
    """The method a run uses, as the :data:`METHOD_FIELDS` record.

    *requested* ``None`` or ``"auto"`` lets :func:`detect_pipeline_method`
    pick, unless *positional_options* names an option the caller explicitly set
    that only a positional run honours: then ``positional``. A plugin request
    (``"plugin"``) alone is the exception: when the detected method has its own
    plugin emitter for *plugin_template* (``None``: ``"auto"``; Scudo), that
    method is kept. Anything else is explicit and returned as is (*allowed*, when
    given, bounds it).
    """
    method = (requested or METHOD_AUTO).strip().lower()
    if method != METHOD_AUTO:
        if allowed and method not in allowed:
            raise CapabilityError(
                f"method must be one of {[METHOD_AUTO, *allowed]}, not {requested!r}",
                category=ErrorCategory.INVALID_INPUT, code="pipeline.invalid_method")
        return explicit_method_record(method)
    pinned = auto_method_record(_choice(
        METHOD_POSITIONAL, REASON_POSITIONAL_OPTIONS, (), options=list(positional_options)))
    if list(positional_options) == ["plugin"]:
        found = detect_pipeline_method(dump_paths, key_material=key_material)
        return auto_method_record(found) if _emits_plugin(found["method"], plugin_template) \
            else pinned
    if positional_options:
        return pinned
    return auto_method_record(detect_pipeline_method(dump_paths, key_material=key_material))


def _emits_plugin(method: str, template: Optional[str]) -> bool:
    """Whether heap *method* emits its own plugin with *template* (positional: no)."""
    from .heap_block_options import heap_plugin_allowed
    from .heap_methods import find_heap_method

    return find_heap_method(method) is not None and heap_plugin_allowed(method, template)


def explicit_method_record(method: str) -> Dict[str, Any]:
    """The :data:`METHOD_FIELDS` record of a method the caller named."""
    return {"method_effective": method, "method_source": SOURCE_EXPLICIT,
            "method_reason": _reason_text(REASON_REQUESTED, {}),
            "method_reason_code": REASON_REQUESTED,
            "method_reason_params": {}}


def auto_method_record(found: Mapping[str, Any]) -> Dict[str, Any]:
    """The :data:`METHOD_FIELDS` record of a detector result (:func:`detect_pipeline_method`).

    A result without ``reason_code`` (a hand-made ``{"method", "reason"}``)
    records ``method_reason_code`` ``None``: a surface then shows the sentence.
    """
    return {"method_effective": found["method"], "method_source": SOURCE_AUTO,
            "method_reason": found["reason"],
            "method_reason_code": found.get("reason_code"),
            "method_reason_params": dict(found.get("reason_params") or {})}


def recorded_method_fields(record: Mapping[str, Any]) -> Dict[str, Any]:
    """*record*'s :data:`METHOD_FIELDS` that are set (not ``None``)."""
    return {k: record[k] for k in METHOD_FIELDS if record.get(k) is not None}


def with_method_record(payload: Mapping[str, Any],
                       record: Mapping[str, Any]) -> Dict[str, Any]:
    """*payload* (a ``candidates.json``) carrying *record*'s :data:`METHOD_FIELDS`.

    Additive: the fields go at the top level, ahead of ``regions`` so a reader
    sees them without scrolling past the region list; absent (``None``) fields
    are left out and every other key is kept as is.
    """
    fields = recorded_method_fields(record)
    out = {k: v for k, v in payload.items() if k != "regions" and k not in fields}
    out.update(fields)
    if "regions" in payload:
        out["regions"] = payload["regions"]
    return out


