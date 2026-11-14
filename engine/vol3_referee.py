"""Referee: score ANY Volatility 3 plugin against the ground-truth sidecars of a corpus.

A corpus directory holds captures ``<stem>.<image>`` (``.lime`` ...) next to a
ground-truth sidecar ``<stem>.secrets.json`` (schema ``memdiver-secrets-gt/1``)
and, optionally, an ISF ``<stem>.isf.json``. The referee runs a plugin over each
capture under each Volatility tree and scores its PROVEN rows against what the
sidecar says is true. What a row *is* (which column carries the secret, which
column says "proven") differs per plugin, so the mapping is a small **column
spec** (data, below), and everything else is shared.

Spec format
-----------
A spec is a dict (JSON / TOML file, or a built-in from
:mod:`memdiver.engine.vol3_referee_specs`)::

    {"plugin_args": ["--verbose"],              # appended after the plugin name
     "plugin_file": "samples/plugins/x.py",     # optional, package-relative plugin source
     "claims": [{...}, ...]}                    # or one claim dict at top level

A **claim** maps one kind of row to one ground-truth path::

    {"name": "dmcrypt_volume_key",              # label in the report (default: secret_path)
     "secret_path": "dmcrypt[*].volume_key_hex",  # path into the sidecar: a.b, a[*], a[0], a.*
     "match": "hex_equal",                      # hex_equal | contains | pid_va
     "row_key_column": "Key",                   # column holding the secret (hex_equal/contains)
     "encoding": "hex",                         # hex | base64 | text: both sides normalised to it
     "proven_column": "Status",                 # rows count as findings only when this ...
     "proven_values": ["proven", "oracle:*"]}   # ... matches one of these (fnmatch globs)

``match`` modes:

* ``hex_equal``  the row's value equals a ground-truth value after normalisation.
* ``contains``   the row's value CONTAINS a ground-truth value (a dump row that embeds the key).
* ``pid_va``     rows are located by ``(pid, address)``: the ground-truth items are records
  (``secret_path`` yields dicts) read through ``secret_pid`` / ``secret_va``; rows through
  ``row_pid_column`` / ``row_va_column``; ``page_align`` compares page starts;
  ``secret_where`` (``{"role": ["hook"]}``) keeps only matching records.

A ``plugin_args`` item ``"@gt:<path>"`` expands to the sidecar values at that path
(``["--pid", "@gt:ssh_tier_a[*].pid"]``); when it expands to nothing the flag before it is dropped.

Scoring
-------
No scoring logic lives here. Matched rows become ``(label, owner, value)`` triples and
:func:`memdiver.engine.artifact_validation.score_capture` (the held-out TP/FP/FN scorer)
scores them: **recall** = true positives / expected; a **false row** is a proven row whose
value is in no ground truth. A capture whose sidecar holds nothing for the claim has
``recall None`` (nothing to find) but its false rows still count.

Layering: ``engine`` may import ``core`` / ``architect``; never ``app``. No
``print``/stdout -- ``logger`` only. No ``volatility3`` import (see ``vol3_subproc``).
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import logging
import os
import re
import subprocess  # nosec B404 - only for TimeoutExpired
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from memdiver.engine import vol3_subproc
from memdiver.engine.artifact_validation import CaptureRun, score_capture
from memdiver.engine.vol3_referee_specs import BUILTIN_SPECS

logger = logging.getLogger("memdiver.engine.vol3_referee")

SIDECAR_SUFFIX = ".secrets.json"
SIDECAR_SCHEMA_PREFIX = "memdiver-secrets-gt/"
ISF_SUFFIX = ".isf.json"
#: Capture image suffixes, in the order a stem's image is looked for.
IMAGE_SUFFIXES = (".lime", ".raw", ".mem", ".vmem", ".dmp", ".msl")
MATCH_MODES = ("hex_equal", "contains", "pid_va")
ENCODINGS = ("hex", "base64", "text")
PAGE_MASK = ~0xFFF
#: Hex characters of a false row's value echoed in the report (never the whole key).
FALSE_SAMPLE_CHARS = 16
FALSE_SAMPLE_COUNT = 10
STDERR_ECHO_CHARS = 600
GT_ARG_PREFIX = "@gt:"

#: ``run_vol``-shaped callable: ``(launcher, VolSpec, *, timeout) -> VolRun``.
Runner = Callable[..., Any]


class RefereeInputError(ValueError):
    """A malformed spec, an unusable corpus or a request over a surface bound."""


# ---------------------------------------------------------------------------
# Spec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Claim:
    """One row-to-ground-truth mapping (see the module docstring)."""

    name: str
    secret_path: str
    match: str = "hex_equal"
    row_key_column: Optional[str] = None
    encoding: str = "hex"
    proven_column: Optional[str] = None
    proven_values: Tuple[str, ...] = ()
    secret_where: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
    secret_pid: Optional[str] = None
    secret_va: Optional[str] = None
    row_pid_column: Optional[str] = None
    row_va_column: Optional[str] = None
    page_align: bool = False

    def row_columns(self) -> List[str]:
        """Every row column this claim reads."""
        named = (self.row_key_column, self.row_pid_column, self.row_va_column, self.proven_column)
        return [c for c in named if c]


@dataclass(frozen=True)
class RefereeSpec:
    plugin_args: Tuple[str, ...] = ()
    plugin_file: Optional[str] = None
    claims: Tuple[Claim, ...] = ()


def _claim_problems(raw: Mapping[str, Any], index: int) -> List[str]:
    where = f"claims[{index}]"
    problems = []
    if not isinstance(raw.get("secret_path"), str) or not raw.get("secret_path"):
        problems.append(f"{where}: secret_path (a path into the sidecar) is required")
    mode = raw.get("match", "hex_equal")
    if mode not in MATCH_MODES:
        problems.append(f"{where}: match {mode!r} is not one of {list(MATCH_MODES)}")
    if raw.get("encoding", "hex") not in ENCODINGS:
        problems.append(f"{where}: encoding {raw.get('encoding')!r} is not one of {list(ENCODINGS)}")
    needed = (("row_pid_column", "row_va_column", "secret_pid", "secret_va") if mode == "pid_va"
              else ("row_key_column",))
    problems += [f"{where}: {key} is required for match {mode!r}" for key in needed if not raw.get(key)]
    if raw.get("secret_where") and mode != "pid_va":
        problems.append(f"{where}: secret_where only applies to match 'pid_va'")
    return problems


def _build_claim(raw: Mapping[str, Any]) -> Claim:
    where = tuple((str(k), tuple(str(x) for x in (v if isinstance(v, (list, tuple)) else [v])))
                  for k, v in (raw.get("secret_where") or {}).items())
    values = raw.get("proven_values") or ()
    return Claim(
        name=str(raw.get("name") or raw["secret_path"]), secret_path=raw["secret_path"],
        match=raw.get("match", "hex_equal"), row_key_column=raw.get("row_key_column"),
        encoding=raw.get("encoding", "hex"), proven_column=raw.get("proven_column"),
        proven_values=tuple(str(v) for v in ([values] if isinstance(values, str) else values)),
        secret_where=where, secret_pid=raw.get("secret_pid"), secret_va=raw.get("secret_va"),
        row_pid_column=raw.get("row_pid_column"), row_va_column=raw.get("row_va_column"),
        page_align=bool(raw.get("page_align")))


def parse_spec(raw: Mapping[str, Any]) -> RefereeSpec:
    """Validate a spec dict (a bare claim dict is a one-claim spec).

    Raises:
        RefereeInputError: every problem found, one per line.
    """
    if not isinstance(raw, Mapping):
        raise RefereeInputError("a referee spec must be a mapping")
    claims_raw = raw.get("claims")
    if claims_raw is None and "secret_path" in raw:
        claims_raw = [raw]
    if not isinstance(claims_raw, (list, tuple)) or not claims_raw:
        raise RefereeInputError("a referee spec needs a non-empty 'claims' list")
    problems: List[str] = []
    for index, claim in enumerate(claims_raw):
        problems += _claim_problems(claim, index) if isinstance(claim, Mapping) \
            else [f"claims[{index}]: must be a mapping"]
    if problems:
        raise RefereeInputError("invalid referee spec:\n" + "\n".join(problems))
    args = raw.get("plugin_args") or ()
    return RefereeSpec(plugin_args=tuple(str(a) for a in args), plugin_file=raw.get("plugin_file"),
                       claims=tuple(_build_claim(c) for c in claims_raw))


def lookup_builtin_spec(plugin: str) -> Optional[Dict[str, Any]]:
    """The built-in spec of *plugin*: exact name, else with trailing ``.Segment`` dropped."""
    parts = str(plugin).split(".")
    for end in range(len(parts), 0, -1):
        found = BUILTIN_SPECS.get(".".join(parts[:end]))
        if found is not None:
            return found
    return None


def load_spec_file(path: Path) -> Dict[str, Any]:
    """Read a ``.json`` or ``.toml`` spec file.

    Raises:
        RefereeInputError: unreadable, not valid JSON/TOML, or an unknown suffix.
    """
    path = Path(path)
    try:
        if path.suffix == ".toml":
            import tomllib
            return tomllib.loads(path.read_text())
        if path.suffix == ".json":
            return json.loads(path.read_text())
    except (OSError, ValueError) as exc:  # tomllib.TOMLDecodeError is a ValueError
        raise RefereeInputError(f"cannot read spec {path}: {exc}") from exc
    raise RefereeInputError(f"spec file {path} must be .json or .toml")


# ---------------------------------------------------------------------------
# Ground truth: path resolution and normalisation
# ---------------------------------------------------------------------------

_PATH_TOKEN = re.compile(r"([^.\[\]]+)|\[(\*|\d+)\]")


def _step(nodes: Iterable[Any], token: str) -> List[Any]:
    out: List[Any] = []
    for node in nodes:
        if token == "*":  # nosec B105 - the wildcard token of a path, not a password
            out += list(node.values()) if isinstance(node, dict) else list(node) \
                if isinstance(node, list) else []
        elif isinstance(node, dict) and token in node:
            out.append(node[token])
        elif token.isdigit() and isinstance(node, list) and int(token) < len(node):
            out.append(node[int(token)])
    return out


def resolve_path(doc: Any, path: str) -> List[Any]:
    """Values of *doc* at ``a.b[*].c`` (``*`` = every list item / dict value), nulls dropped."""
    nodes = [doc]
    for name, index in _PATH_TOKEN.findall(path):
        nodes = _step(nodes, name or index)
    leaves = [leaf for node in nodes for leaf in (node if isinstance(node, list) else [node])]
    return [leaf for leaf in leaves if leaf is not None]


def normalise(value: Any, encoding: str) -> Optional[str]:
    """Comparable text of *value* under *encoding* (``None`` when it cannot be read)."""
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    if encoding == "text":
        return text.lower()
    if encoding == "base64":
        try:
            return base64.b64decode(text, validate=True).hex()
        except (binascii.Error, ValueError):
            return None
    cleaned = re.sub(r"[\s:]", "", text.lower())
    return cleaned[2:] if cleaned.startswith("0x") else cleaned


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


def _pid_va_key(pid: Any, va: Any, page_align: bool) -> Optional[str]:
    pid_n, va_n = _as_int(pid), _as_int(va)
    if pid_n is None or va_n is None:
        return None
    return f"{pid_n}:{(va_n & PAGE_MASK) if page_align else va_n:#x}"


def _record_wanted(claim: Claim, record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    return all(str(record.get(key)) in allowed for key, allowed in claim.secret_where)


def gt_keys(claim: Claim, truth: Mapping[str, Any]) -> Set[str]:
    """The normalised ground-truth values (or ``pid:va`` keys) a claim expects."""
    items = resolve_path(truth, claim.secret_path)
    if claim.match == "pid_va":
        keys = (_pid_va_key(_first(resolve_path(r, claim.secret_pid or "")),
                            _first(resolve_path(r, claim.secret_va or "")), claim.page_align)
                for r in items if _record_wanted(claim, r))
        return {k for k in keys if k}
    return {k for k in (normalise(v, claim.encoding) for v in items) if k}


def _first(values: List[Any]) -> Any:
    return values[0] if values else None


def expand_plugin_args(args: Sequence[str], truth: Mapping[str, Any]) -> List[str]:
    """Plugin args with every ``@gt:<path>`` replaced by the sidecar's values."""
    out: List[str] = []
    for arg in args:
        if not arg.startswith(GT_ARG_PREFIX):
            out.append(arg)
            continue
        values = [str(v) for v in resolve_path(truth, arg[len(GT_ARG_PREFIX):])]
        if values:
            out += values
        elif out and out[-1].startswith("-"):
            out.pop()  # the flag that wanted these values has nothing to say
    return out


# ---------------------------------------------------------------------------
# Rows: key, proven, match
# ---------------------------------------------------------------------------


def is_proven(claim: Claim, row: Mapping[str, Any]) -> bool:
    """A row is a finding when its proven column matches a proven value (no column: always)."""
    if claim.proven_column is None:
        return True
    cell = str(row.get(claim.proven_column))
    return any(fnmatchcase(cell, pattern) for pattern in claim.proven_values)


def row_key(claim: Claim, row: Mapping[str, Any]) -> Optional[str]:
    """The comparable key of a row, or ``None`` when its cells carry none."""
    if claim.match == "pid_va":
        return _pid_va_key(row.get(claim.row_pid_column or ""), row.get(claim.row_va_column or ""),
                           claim.page_align)
    return normalise(row.get(claim.row_key_column or ""), claim.encoding)


def match_row(claim: Claim, key: str, gt: Set[str]) -> List[str]:
    """The ground-truth values this row key accounts for (empty: a false row)."""
    if claim.match == "contains":
        return sorted(g for g in gt if g in key)
    return [key] if key in gt else []


# ---------------------------------------------------------------------------
# Scoring one capture (the shared scorer does the TP/FP/FN)
# ---------------------------------------------------------------------------


@dataclass
class ClaimScore:
    claim: str
    expected: int
    true_positives: int
    false_rows: int
    missed: int
    false_samples: List[str] = field(default_factory=list)

    @property
    def recall(self) -> Optional[float]:
        return round(self.true_positives / self.expected, 4) if self.expected else None

    def to_dict(self) -> Dict[str, Any]:
        return {"claim": self.claim, "expected": self.expected,
                "true_positives": self.true_positives, "false_rows": self.false_rows,
                "missed": self.missed, "recall": self.recall, "false_samples": self.false_samples}


def _claim_run(claim: Claim, rows: Sequence[Mapping[str, Any]], gt: Set[str],
               capture: str) -> Tuple[CaptureRun, Set[str]]:
    """Proven rows as ``ok`` rows of the shared scorer; also the keys no ground truth explains."""
    scored: List[Dict[str, Any]] = []
    unexplained: Set[str] = set()
    for row in rows:
        key = row_key(claim, row) if is_proven(claim, row) else None
        if key is None:
            continue
        hits = match_row(claim, key, gt)
        unexplained |= set() if hits else {key}
        scored += [{"Label": claim.name, "ValueHex": value, "Status": "ok"} for value in hits or [key]]
    return CaptureRun(capture=capture, rows=scored), unexplained


def score_claim(claim: Claim, truth: Mapping[str, Any], rows: Sequence[Mapping[str, Any]],
                capture: str) -> ClaimScore:
    """Score one claim of one capture with :func:`artifact_validation.score_capture`."""
    gt = gt_keys(claim, truth)
    run, unexplained = _claim_run(claim, rows, gt, capture)
    expected = {(claim.name, "", value) for value in gt}
    result = score_capture(run, expected, labels=[claim.name])
    samples = sorted(v[:FALSE_SAMPLE_CHARS] for v in unexplained)[:FALSE_SAMPLE_COUNT]
    return ClaimScore(claim=claim.name, expected=result.expected,
                      true_positives=result.true_positives, false_rows=result.false_positives,
                      missed=result.false_negatives, false_samples=samples)


def missing_columns(spec: RefereeSpec, rows: Sequence[Mapping[str, Any]]) -> List[str]:
    """Spec columns that appear in no row: a wrong spec would otherwise read as recall 0."""
    if not rows:
        return []
    present = {name for row in rows for name in row}
    return [f"{claim.name}: column {col!r} is in no row"
            for claim in spec.claims for col in claim.row_columns() if col not in present]


# ---------------------------------------------------------------------------
# Corpus discovery
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Capture:
    stem: str
    image: Path
    sidecar: Path
    isf: Optional[Path]


def _image_of(corpus: Path, stem: str) -> Optional[Path]:
    return next((p for p in (corpus / (stem + s) for s in IMAGE_SUFFIXES) if p.is_file()), None)


def _sidecar_problem(sidecar: Path) -> Optional[str]:
    try:
        schema = str(json.loads(sidecar.read_text()).get("schema", ""))
    except (OSError, ValueError, AttributeError) as exc:
        return f"unreadable sidecar: {exc}"
    return None if schema.startswith(SIDECAR_SCHEMA_PREFIX) else f"unsupported sidecar schema {schema!r}"


def _stems_without_sidecar(corpus: Path) -> List[str]:
    stems = {p.name[:-len(s)] for p in corpus.iterdir() if p.is_file()
             for s in IMAGE_SUFFIXES if p.name.endswith(s)}
    return sorted(s for s in stems if not (corpus / (s + SIDECAR_SUFFIX)).is_file())


def discover_captures(corpus: Path, name_filter: Sequence[str] = ()) -> Tuple[List[Capture], List[Dict[str, str]]]:
    """``(captures with image + valid sidecar, skipped)``; *name_filter* keeps stems containing any."""
    corpus = Path(corpus)
    captures: List[Capture] = []
    skipped = [{"capture": s, "reason": "no ground-truth sidecar"} for s in _stems_without_sidecar(corpus)]
    for sidecar in sorted(corpus.glob("*" + SIDECAR_SUFFIX)):
        stem = sidecar.name[:-len(SIDECAR_SUFFIX)]
        image, problem = _image_of(corpus, stem), _sidecar_problem(sidecar)
        reason = "no capture image beside the sidecar" if image is None else problem
        if reason or image is None:
            skipped.append({"capture": stem, "reason": reason or "no capture image beside the sidecar"})
        elif not name_filter or any(f in stem for f in name_filter):
            isf = corpus / (stem + ISF_SUFFIX)
            captures.append(Capture(stem, image, sidecar, isf if isf.is_file() else None))
    return captures, [s for s in skipped if not name_filter or any(f in s["capture"] for f in name_filter)]


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tree:
    """One Volatility tree: a report name and its launcher."""

    name: str
    launcher: Any


@dataclass(frozen=True)
class PluginTarget:
    """What ``vol`` is asked to run: a plugin NAME and the ``-p`` directories that provide it."""

    name: str
    plugin_dirs: Tuple[Path, ...] = ()


def _stem_digest(capture: Capture) -> str:
    return hashlib.sha256(capture.stem.encode()).hexdigest()[:12]


def _symbol_dir(work: Path, capture: Capture, digest: Optional[str] = None) -> Optional[Path]:
    """A ``<work>/sym-<hash>/linux/`` directory linking the capture's ISF (``vol -s``)."""
    if capture.isf is None:
        return None
    return vol3_subproc.isf_symbol_dir(capture.isf, work / ("sym-" + (digest or _stem_digest(capture))))


def _vol_spec(target: PluginTarget, capture: Capture, tree: Tree, work: Path,
              plugin_args: Sequence[str]) -> Any:
    digest = _stem_digest(capture)  # computed once: keys the cache, output and symbol dirs
    cache = work / f"cache-{tree.name}-{digest}"  # one vol cache per (tree, capture): never shared
    out = work / f"out-{tree.name}-{digest}"
    cache.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    symbols = _symbol_dir(work, capture, digest)
    spec = vol3_subproc.named_plugin_spec(
        target.name, capture.image, plugin_dirs=target.plugin_dirs,
        symbol_dirs=[symbols] if symbols else (), plugin_args=plugin_args, output_dir=out)
    return dataclasses.replace(spec, cache_path=str(cache))


def _invoke(runner: Runner, tree: Tree, vol_spec: Any, timeout: float) -> Tuple[str, Any, str, str]:
    """``(exit_status, rows, framework, stderr_tail)``; a failed run is data, never an exception."""
    try:
        run = runner(tree.launcher, vol_spec, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"timeout after {timeout:g}s", [], "", ""
    except (ValueError, RuntimeError, OSError) as exc:
        return f"error: {exc}", [], "", ""
    status = "ok" if run.returncode == 0 else f"exit {run.returncode}"
    tail = "" if run.returncode == 0 else run.stderr_tail.strip()[-STDERR_ECHO_CHARS:]
    framework = (run.framework or "").replace("Volatility 3 Framework", "").strip()
    return status, run.rows, framework, tail


def _score_rows(spec: RefereeSpec, truth: Mapping[str, Any], rows: Sequence[Mapping[str, Any]],
                capture: str) -> Dict[str, Any]:
    scores = [score_claim(c, truth, rows, capture) for c in spec.claims]
    expected = sum(s.expected for s in scores)
    found = sum(s.true_positives for s in scores)
    return {"expected": expected, "true_positives": found,
            "false_rows": sum(s.false_rows for s in scores),
            "missed": sum(s.missed for s in scores),
            "recall": round(found / expected, 4) if expected else None,
            "claims": [s.to_dict() for s in scores],
            "warnings": missing_columns(spec, rows)}


def _run_capture_tree(capture: Capture, truth: Mapping[str, Any], tree: Tree, target: PluginTarget,
                      spec: RefereeSpec, args: Sequence[str], work: Path, timeout: float,
                      runner: Runner) -> Dict[str, Any]:
    started = time.monotonic()
    status, rows, framework, tail = _invoke(
        runner, tree, _vol_spec(target, capture, tree, work, args), timeout)
    record = {"capture": capture.stem, "tree": tree.name, "framework": framework,
              "exit_status": status, "ok": status == "ok", "rows": len(rows),
              "seconds": round(time.monotonic() - started, 3), "stderr_tail": tail}
    record.update(_score_rows(spec, truth, rows, capture.stem))
    return record


def _summarise(records: Sequence[Mapping[str, Any]], trees: Sequence[Tree]) -> List[Dict[str, Any]]:
    out = []
    for tree in trees:
        mine = [r for r in records if r["tree"] == tree.name]
        expected = sum(r["expected"] for r in mine)
        found = sum(r["true_positives"] for r in mine)
        out.append({"tree": tree.name, "runs": len(mine), "failed_runs": sum(not r["ok"] for r in mine),
                    "expected": expected, "true_positives": found,
                    "false_rows": sum(r["false_rows"] for r in mine),
                    "recall": round(found / expected, 4) if expected else None,
                    "seconds": round(sum(r["seconds"] for r in mine), 3)})
    return out


def default_workers() -> int:
    """The default size of the (capture x tree) pool: ``min(2, os.cpu_count())``."""
    return max(1, min(2, os.cpu_count() or 1))


def referee_corpus(target: PluginTarget, spec: RefereeSpec, corpus: Path, trees: Sequence[Tree],
                   work_dir: Path, *, pid_filter: Sequence[int] = (),
                   capture_filter: Sequence[str] = (), timeout: float = 900,
                   max_captures: Optional[int] = None, runner: Runner = vol3_subproc.run_vol,
                   workers: Optional[int] = None) -> Dict[str, Any]:
    """Run *target* over every capture of *corpus* under every tree and score it.

    Returns ``{"captures": [one record per capture x tree], "skipped": [...], "summary":
    [one per tree]}``. A run that times out, exits non-zero or is refused is a record with
    its ``exit_status`` and recall 0 (when something was expected), never an exception.
    The (capture x tree) runs are independent (each has its own vol cache dir) and run on
    a bounded pool of *workers* threads (default :func:`default_workers`); the records
    stay in capture-then-tree order whatever the finish order.

    Raises:
        RefereeInputError: the corpus is not a directory, or holds more than
            *max_captures* matching captures.
    """
    corpus = Path(corpus)
    if not corpus.is_dir():
        raise RefereeInputError(f"corpus is not a directory: {corpus}")
    captures, skipped = discover_captures(corpus, capture_filter)
    if max_captures is not None and len(captures) > max_captures:
        raise RefereeInputError(f"{len(captures)} captures matched; at most {max_captures} per "
                                "request on this surface (narrow with capture_filter or use the CLI)")
    jobs = [(capture, tree) for capture in captures for tree in trees]
    pool_size = max(1, workers) if workers else default_workers()
    work = Path(work_dir)

    def run_job(job: Tuple[Capture, Tree]) -> Dict[str, Any]:
        capture, tree = job
        truth = json.loads(capture.sidecar.read_text())
        args = expand_plugin_args(spec.plugin_args, truth)
        args += ["--pid", *map(str, pid_filter)] if pid_filter else []
        return _run_capture_tree(capture, truth, tree, target, spec, args, work, timeout, runner)

    with ThreadPoolExecutor(max_workers=min(pool_size, max(1, len(jobs)))) as pool:
        records = list(pool.map(run_job, jobs))  # map keeps submission (capture, tree) order
    return {"plugin": target.name, "corpus": str(corpus), "captures": records, "skipped": skipped,
            "summary": _summarise(records, trees)}


# ---------------------------------------------------------------------------
# Reporting and the gate helper
# ---------------------------------------------------------------------------


def _fraction(found: int, expected: int, recall: Optional[float]) -> str:
    return "n/a (nothing expected)" if recall is None else f"{found}/{expected} = {recall:.2f}"


def render_table(payload: Mapping[str, Any]) -> List[str]:
    """One line per capture x tree (recall, false rows, runtime, exit), then a total per tree."""
    rows = [("capture", "vol", "framework", "exit", "recall", "false", "seconds")]
    for r in payload["captures"]:
        rows.append((r["capture"], r["tree"], r["framework"] or "-", r["exit_status"],
                     _fraction(r["true_positives"], r["expected"], r["recall"]),
                     str(r["false_rows"]), f"{r['seconds']:.1f}"))
    for s in payload["summary"]:
        rows.append(("TOTAL", s["tree"], "-", f"{s['failed_runs']} failed",
                     _fraction(s["true_positives"], s["expected"], s["recall"]),
                     str(s["false_rows"]), f"{s['seconds']:.1f}"))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip() for row in rows]
    lines += [f"skipped {s['capture']}: {s['reason']}" for s in payload["skipped"]]
    lines += [f"warning {r['capture']}/{r['tree']}: {w}" for r in payload["captures"] for w in r["warnings"]]
    return lines


def claim_check(payload: Mapping[str, Any], *, min_recall: float = 1.0,
                max_false_rows: int = 0) -> List[str]:
    """Problems of a referee *payload* against a gate's bar (empty: it passes).

    Every capture x tree must have exited ``ok``, expected something, reached *min_recall*
    and produced at most *max_false_rows* false rows. A gate test asserts ``== []``.
    """
    if not payload["captures"]:
        return ["no capture was scored"]
    problems = []
    for r in payload["captures"]:
        where = f"{r['capture']}/{r['tree']}"
        if not r["ok"]:
            problems.append(f"{where}: {r['exit_status']}")
        if r["recall"] is None:
            problems.append(f"{where}: nothing expected (the sidecar holds no ground truth for this plugin)")
        elif r["recall"] < min_recall:
            problems.append(f"{where}: recall {r['recall']} < {min_recall}")
        if r["false_rows"] > max_false_rows:
            problems.append(f"{where}: {r['false_rows']} false rows > {max_false_rows}")
    return problems
