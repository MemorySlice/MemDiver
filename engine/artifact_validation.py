"""Held-out validation of an exported artifact-model plugin (P4, memo §9/§10).

The plugin is run exactly as it would be deployed — one capture, no corpus,
no agent — and its rows are scored against ground truth the plugin never saw.

**Memory-access contract.** A ``structure`` plugin decodes fields at fixed
deltas, which is only sound on a virtually contiguous layer. A capture's
CAPTURED VA runs are exactly that, so each run is materialized as its own
buffer and scanned with ``contiguous=True``. Runs are never concatenated:
gluing two non-adjacent runs would fabricate contiguity at the seam (and a
"field" read across it). Uncaptured memory is reported, never scanned as zeros.

**Scoring.** Ground truth is a set of ``(label, owner_hex, value_hex)``
triples, e.g. NSS keylog lines ``(CLIENT_TRAFFIC_SECRET_0, client_random,
secret)``. A recovered row is a true positive when ``(label, value)`` is
expected; its relationship is correct when the owner matches too. Every
other ``ok`` row of an expected label is a false positive.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from memdiver.architect.artifact_model import HeldOutResult, Validation

Triple = Tuple[str, str, str]  # (label, owner_hex, value_hex)


@dataclass
class CaptureRun:
    """The plugin's rows on one capture, with what was and was not scanned."""

    capture: str
    rows: List[Dict[str, Any]] = field(default_factory=list)
    scanned_bytes: int = 0
    scanned_runs: int = 0
    seconds: float = 0.0


def run_plugin_on_capture(plugin_source: str, source: Any, capture: str, *,
                          min_run: int = 64) -> CaptureRun:
    """Scan every captured VA run of an OPENED VA-bearing *source* separately."""
    from memdiver.engine.vol3_verify import run_rows_over_buffer
    span = source.va_span_start()
    if span is None:
        raise ValueError(f"{capture}: no open VA view; open the source first")
    out, started = CaptureRun(capture=capture), time.monotonic()
    for run_va, data in _captured_buffers(source, span, min_run):
        rows = run_rows_over_buffer(plugin_source, data, extra_config={"contiguous": True})
        out.rows += [_with_va(row, run_va) for row in rows]
        out.scanned_bytes += len(data)
        out.scanned_runs += 1
    out.seconds = round(time.monotonic() - started, 3)
    return out


def _captured_buffers(source: Any, span: int, min_run: int) -> Iterable[Tuple[int, bytes]]:
    """``(va, bytes)`` per captured sub-run (a truncated run yields only its captured part)."""
    for run_va, length, _vas in source.captured_runs():
        if length < min_run:
            continue
        data, valid = source.read_range_valid(run_va - span, length, "va")
        for start, n in valid:
            if n >= min_run:
                yield run_va + start, data[start:start + n]


def _with_va(row: Dict[str, Any], run_va: int) -> Dict[str, Any]:
    out = dict(row)
    for key in ("StructOffset", "PatternOffset"):
        if isinstance(out.get(key), int):
            out[key.replace("Offset", "VA")] = run_va + out[key]
    return out


def score_capture(run: CaptureRun, expected: Set[Triple],
                  labels: Optional[Sequence[str]] = None,
                  owned_labels: Optional[Set[str]] = None) -> HeldOutResult:
    """Score one capture; only *labels* (default: the expected labels) count.

    Relationships are checked only for *owned_labels* (the labels whose field
    is the source of an ``owned_by`` relationship); ``None`` checks none."""
    owned = set(owned_labels or ())
    wanted = set(labels) if labels is not None else {t[0] for t in expected}
    found = _recovered_triples(run.rows, wanted)
    by_value = {(label, value): owner for label, owner, value in expected}
    hits = {(label, value) for label, _owner, value in found if (label, value) in by_value}
    owners_ok = {t for t in found if t[0] in owned and by_value.get((t[0], t[2])) == t[1]}
    return HeldOutResult(
        capture=run.capture, expected=len(expected), true_positives=len(hits),
        false_positives=len({(t[0], t[2]) for t in found} - hits),
        false_negatives=len(set(by_value) - hits),
        relationships_correct=len(owners_ok), relationships_checked=len({h for h in hits if h[0] in owned}),
        detail=f"{run.scanned_runs} runs / {run.scanned_bytes} bytes scanned in {run.seconds}s")


def tp_windows(run: CaptureRun, expected: Set[Triple],
               labels: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    """Per true positive, the prefilter windows (0 = primary) that found it.

    Rows come from the plugin's ``Windows`` column ("0,2"); a plugin without it
    (byte-pattern or older export) reports no window ids."""
    wanted = set(labels) if labels is not None else {t[0] for t in expected}
    want = {(label, value) for label, _owner, value in expected if label in wanted}
    found: Dict[Tuple[str, str], Set[int]] = {}
    for r in run.rows:
        key = (str(r.get("Label")), str(r.get("ValueHex")).lower())
        if r.get("Status") != "ok" or key not in want:
            continue
        ids = {int(x) for x in str(r.get("Windows") or "").split(",") if x.strip().isdigit()}
        found.setdefault(key, set()).update(ids)
    return [{"label": label, "windows": sorted(ids)} for (label, _v), ids in sorted(found.items())]


def window_redundancy(per_capture: Mapping[str, Sequence[Mapping[str, Any]]]) -> Dict[str, Any]:
    """``{tp_by_window: {id: n}, tps_found_by_multiple_windows, tp_total}`` over all captures."""
    by_window: Dict[str, int] = {}
    multi = total = 0
    for tps in per_capture.values():
        for tp in tps:
            total += 1
            multi += len(tp["windows"]) >= 2
            for w in tp["windows"]:
                by_window[str(w)] = by_window.get(str(w), 0) + 1
    return {"tp_by_window": dict(sorted(by_window.items())),
            "tps_found_by_multiple_windows": multi, "tp_total": total}


def _recovered_triples(rows: Sequence[Dict[str, Any]], labels: Set[str]) -> Set[Triple]:
    return {(str(r.get("Label")), str(r.get("OwnerHex") or "").lower(), str(r.get("ValueHex")).lower())
            for r in rows if r.get("Status") == "ok" and r.get("Label") in labels}


def capture_verdict(result: HeldOutResult, scanned_runs: int) -> str:
    """One capture's verdict. Nothing expected or nothing scanned proves nothing
    (``indeterminate``); else ``pass`` only when exact: all expected found, no
    false positive, every checked relationship right."""
    if result.expected == 0 or scanned_runs <= 0:
        return "indeterminate"
    exact = (result.false_negatives == 0 and result.false_positives == 0
             and result.relationships_correct == result.relationships_checked)
    return "pass" if exact else "fail"


def verdict(results: Sequence[HeldOutResult], scanned_runs: Mapping[str, int]) -> str:
    """``fail`` if any capture fails; else ``indeterminate`` if any capture (or
    the whole set) is indeterminate; else ``pass``. A capture missing from
    *scanned_runs* counts as nothing scanned."""
    if not results:
        return "indeterminate"
    each = [capture_verdict(r, scanned_runs.get(r.capture, 0)) for r in results]
    if "fail" in each:
        return "fail"
    return "indeterminate" if "indeterminate" in each else "pass"


def capture_identity(path: str) -> Tuple[Any, ...]:
    """What a capture IS, for the held-out leak check.

    ``.mdview`` descriptors: ``("view", image sha256 (else resolved image path),
    view kind, pid)`` - two descriptor files on the same image+pid are ONE
    capture, different pids of one image are different captures. An ``.msl``
    MemDiver EXTRACTED from an image (its import note names ``image_sha256`` and
    ``pid``) is that same process view: ``("view", image sha256, "process", pid)``,
    so it and the ``.mdview`` it came from compare equal. Anything else (a native
    ``.msl``, a raw dump, an unreadable file): ``("path", resolved path)``."""
    from pathlib import Path

    p = Path(path).expanduser()
    resolved = str(p.resolve(strict=False))
    if p.suffix == ".mdview" and p.is_file():
        try:
            from memdiver.core.image.view_descriptor import ViewDescriptor
            d = ViewDescriptor.read(p)
            image = d.image_sha256 or str(d.image_path(p).resolve(strict=False))
            return ("view", image, d.view.value, d.pid)
        except (ValueError, KeyError, TypeError, OSError):
            pass
    if p.suffix == ".msl" and p.is_file():
        extracted = extracted_msl_origin(p)
        if extracted is not None:
            return process_capture_identity(*extracted)
    return ("path", resolved)


def process_capture_identity(image_sha256: str, pid: int) -> Tuple[Any, ...]:
    """The :func:`capture_identity` of process *pid* of the image with that sha256."""
    from memdiver.core.image.view_descriptor import ViewKind
    return ("view", str(image_sha256), ViewKind.PROCESS.value, int(pid))


def is_held_out(identity: Optional[Tuple[Any, ...]], learned: Iterable[Tuple[Any, ...]]) -> bool:
    """True only for a KNOWN identity no learned capture shares (never claimed by default)."""
    return identity is not None and identity not in set(learned)


#: Note keys of an image extraction (``msl.image_extract._note``) naming its origin.
_NOTE_IMAGE_SHA, _NOTE_PID = "image_sha256", "pid"


def extracted_msl_origin(path: Any) -> Optional[Tuple[str, int]]:
    """``(image sha256, pid)`` of an image-extracted ``.msl``, else ``None``.

    Read from the IMPORT_PROVENANCE note ``msl.image_extract`` writes (a
    region-filtered copy keeps it). A native capture, an encrypted file this
    call cannot read, or a note without both fields gives ``None``. The
    16-byte header is peeked first, so only a plaintext IMPORTED file is
    opened (a native capture or an encrypted container never is).
    """
    if not _plain_imported_msl(path):
        return None
    try:
        from memdiver.msl.reader import MslReader
        from memdiver.msl.source_format import IMAGE_EXTRACT_NOTE_MARKER, reader_is_image_extracted
        with MslReader(path) as reader:
            if not reader_is_image_extracted(reader):
                return None
            notes = [p.note or "" for p in reader.collect_import_provenance()]
    except Exception:  # noqa: BLE001 - identity is best effort: unreadable -> a path identity
        return None
    for note in notes:
        if IMAGE_EXTRACT_NOTE_MARKER in note:
            origin = parse_extract_note(note)
            if origin is not None:
                return origin
    return None


#: ``.msl`` file header: magic (8 bytes), endianness, size, version, flags u32 LE at 0x0C.
_MSL_FLAGS_AT, _MSL_HEADER_PEEK = 0x0C, 0x10


def _plain_imported_msl(path: Any) -> bool:
    """Header peek: an ``.msl`` with the IMPORTED flag and without ENCRYPTED."""
    import struct

    from memdiver.msl.enums import HeaderFlag
    from memdiver.msl.reader import FILE_MAGIC
    try:
        with open(path, "rb") as handle:
            head = handle.read(_MSL_HEADER_PEEK)
    except OSError:
        return False
    if len(head) < _MSL_HEADER_PEEK or head[:8] != FILE_MAGIC:
        return False
    flags = struct.unpack_from("<I", head, _MSL_FLAGS_AT)[0]
    return bool(flags & HeaderFlag.IMPORTED) and not flags & HeaderFlag.ENCRYPTED


def parse_extract_note(note: str) -> Optional[Tuple[str, int]]:
    """``(image_sha256, pid)`` from ``"<marker>; image_sha256=..; pid=..; ..."``; first value wins."""
    fields: Dict[str, str] = {}
    for segment in note.split(";"):
        key, sep, value = segment.partition("=")
        if sep and key.strip() not in fields:
            fields[key.strip()] = value.strip()
    sha, pid = fields.get(_NOTE_IMAGE_SHA, ""), fields.get(_NOTE_PID, "")
    if not sha or not pid.isdigit():
        return None
    return sha.lower(), int(pid)


def validation_record(learned_on: Sequence[str], results: Sequence[HeldOutResult],
                      scanned_runs: Mapping[str, int]) -> Validation:
    held = {r.capture for r in results}
    learned_ids = {capture_identity(p) for p in learned_on}
    leaked = {c for c in held if c in set(learned_on) or capture_identity(c) in learned_ids}
    if leaked:
        raise ValueError(f"held-out captures were used for learning: {sorted(leaked)}")
    return Validation(learned_on=tuple(learned_on), held_out=tuple(results),
                      verdict=verdict(results, scanned_runs))
