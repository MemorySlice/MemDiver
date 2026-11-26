#!/usr/bin/env python3
"""Run the selected Volatility plugins across images and Volatility builds with negative controls.

Runs ``vol -p <plugins> -f <image> <plugin>`` through ``engine.vol3_subproc`` for each cell and
judges it by ONE rule:

* ``pass`` (``✓``): exit 0, no Python traceback, no ``proven`` row the image cannot justify;
* ``refusal`` (``R``): a NAMED, explained refusal (a coded ``error:...`` verdict, an
  "unsupported" message, or vol itself saying the image/ISF cannot satisfy the plugin);
* ``fail`` (``✗``): a traceback, an unexplained non-zero exit, or a ``proven`` row on an image
  that does not contain the target (the negative control);
* ``timeout`` (``T``): the wall-clock ceiling hit;
* ``positive`` (``P``, counts as a pass): ONLY for a plugin with ``session_positive`` (``memdiver.ssh``) on the
  IMAGE corpus, when every ``proven`` row's pid is an ``sshd``/``sshd-session`` process whose parent is also
  ``sshd``/``sshd-session`` (taken from the image's ``linux.pslist`` run). Those images were acquired over
  an SSH session, so the live session's keys are really in them; any other proven row stays ``fail``.

"Contains the target": for the reference captures the ``<stem>.secrets.json`` sidecar says which
features exist (``dmcrypt``, ``ssh``, ``gocryptfs``...); a plugin whose feature is absent is a
negative control. The IMAGE corpus has no secrets, so EVERY ``proven`` row there is a failure
unless :data:`PROVEN_ALLOWLIST` (or ``--allowlist``) names the (plugin, image-stem) pair.

Inputs are environment variables only (never paths in the repo):

* ``MEMDIVER_IMAGE_CORPUS``    dir of ``<stem>.lime`` + ``<stem>.isf.json`` images;
* ``MEMDIVER_SECRETS_CORPUS``  dir of the reference captures with ``.secrets.json`` sidecars;
* ``MEMDIVER_VOL3_VOL``        the stock ``vol`` (default: ``vol`` beside this python);
* ``MEMDIVER_VOL3_ALT_VOL_PY`` a second tree's ``vol.py`` (e.g. 2.28.2);
* ``MEMDIVER_VOL3_ALT_PYTHON`` that tree's interpreter (default: the launcher's own resolution).

Opt-in columns (``--extra``; :data:`EXTRA_PLUGINS`, not part of :data:`DEFAULT_PLUGINS`, so the C-ROB1
cell counts do not move): ``memdiver.sibling_diff.SiblingDiff`` and ``memdiver.extract.Extract``. Both
need a selector, and the matrix chooses one per (tree, image) from a ``linux.pslist.PsList`` run:

* ``Extract --pid P --out-dir D``: P is the lowest userspace pid (pid 1 when listed; kernel threads,
  ``PPID`` 2, and pid 2 are skipped); D is a fresh scratch dir, deleted after the cell;
* ``SiblingDiff --comm C``: C is the userspace command with the most processes (at least two, ties by
  name), i.e. the largest sibling group the image really has;
* no userspace process listed (stock ``linux.pslist`` returns 0 rows on some images): the plugin runs
  with no selector and its own ``refused`` row names why.

Both plugins print a ``refused`` row (Status/Code/Detail) with exit 0 instead of failing. For these
columns (``refused_rows``) a result whose rows ALL are ``refused`` counts as a NAMED REFUSAL (``R``,
note ``code: detail``), never as a silent-empty failure and never as a pass. Neither column can prove
anything (no ``Proven`` column; a proven row would still fail the negative control).

Two more opt-in columns follow the same rules:

* ``memdiver.keyscan.KeyScan --pid P``: the selector is chosen like Extract's (same P, same no-selector
  fallback, no ``--out-dir``); it is a ``refused_rows`` column too, so all-``refused`` rows are a NAMED
  REFUSAL. It has no feature, so a proven row fails the negative control.
* ``memdiver.ssh_hostkeys.SSHHostKeys`` (OpenSSH shielded sshd host keys / ssh-agent keys, unshielded and
  proven): NO selector, its default scope is every ``sshd``, ``sshd-session``, ``sshd-auth``,
  ``ssh-agent`` and ``ssh`` process. Its ``Verdict`` column is judged like any verdict column, and it
  targets feature ``ssh``: a proven host key passes on a reference capture whose sidecar lists ``ssh``
  (all six run an OpenSSH sshd), while a proven host key on a capture without that feature (no
  OpenSSH server), or on the image corpus without an allowlist entry, fails the negative control.

Resumable: cells already in ``--results`` are skipped. At most two vol processes run at once and
never two on the same (tree, image), because one private ``--cache-path`` per pair is not safe to
share.

    python scripts/vol3_matrix.py --corpus image --trees stock --results r.json --markdown r.md
"""
from __future__ import annotations

import argparse
from collections import Counter
import dataclasses
import json
import logging
import os
import re
import shutil
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

REPO = Path(__file__).resolve().parents[1]

from memdiver.engine import vol3_subproc as sub  # noqa: E402

logger = logging.getLogger("vol3_matrix")

PASS, REFUSAL, FAIL, TIMEOUT, POSITIVE = "pass", "refusal", "fail", "timeout", "positive"
SYMBOL = {PASS: "✓", REFUSAL: "R", FAIL: "✗", TIMEOUT: "T", POSITIVE: "P"}
#: Statuses that count as a pass in the summary (a ``P`` is a pass with a stronger claim).
PASSING = (PASS, POSITIVE)
SESSION_COMMS = frozenset({"sshd", "sshd-session"})
MAX_WORKERS = max(1, min(2, os.cpu_count() or 1))  # the default pool size; --workers overrides
DEFAULT_TIMEOUT = 900

#: (plugin, image stem) pairs where a ``proven`` row on the IMAGE corpus is legitimate. Starts empty.
PROVEN_ALLOWLIST: FrozenSet[Tuple[str, str]] = frozenset()


@dataclass(frozen=True)
class PluginSpec:
    """One plugin of the matrix: vol name, extra args, sidecar feature it targets, its ``-p`` dir."""

    name: str
    args: Tuple[str, ...] = ()
    feature: Optional[str] = None  # sidecar key; None = never expected to prove anything
    where: str = "suite"           # "suite" = vol3plugins/, "sample" = samples/plugins/
    expect_rows: bool = False      # a Linux image always has processes/keys: 0 rows = silent no-op
    target: Optional[str] = None   # "pid" | "comm": the matrix picks the selector from a pslist run
    refused_rows: bool = False     # all-``refused`` rows (Status/Code/Detail) = a named refusal
    scratch_out_dir: bool = False  # the plugin writes files: give it a fresh ``--out-dir``, deleted after
    session_positive: bool = False  # image corpus: proven rows of an SSH-session child count as ``P``

    @property
    def label(self) -> str:
        return self.name.split(".")[-1] if self.where == "sample" else self.name


DEFAULT_PLUGINS: Tuple[PluginSpec, ...] = (
    PluginSpec("memdiver.page_sharing.PageSharing", ("--group",), expect_rows=True),
    PluginSpec("memdiver.ssh.SSHKeys", feature="ssh", session_positive=True),
    PluginSpec("memdiver.wireguard_go.WireGuardGo", feature="wireguard_go"),
    PluginSpec("linux.dmcrypt.DmCrypt", ("--verbose",), feature="dmcrypt"),
    PluginSpec("linux.wireguard.WireGuard", feature="wireguard"),
    PluginSpec("linux.keyring.Keyring", feature="keys", expect_rows=True),
    PluginSpec("linux.fscrypt.Fscrypt", feature="fscrypt"),
    PluginSpec("linux.ecryptfs.Ecryptfs", feature="ecryptfs"),
    PluginSpec("memdiver_gocryptfs.MemDiverSynthGocryptfs", feature="gocryptfs", where="sample"),
)

#: The opt-in columns (``--extra``): the sibling differential and the process extractor.
EXTRA_PLUGINS: Tuple[PluginSpec, ...] = (
    PluginSpec("memdiver.sibling_diff.SiblingDiff", target="comm", refused_rows=True),
    PluginSpec("memdiver.extract.Extract", target="pid", refused_rows=True, scratch_out_dir=True),
    PluginSpec("memdiver.keyscan.KeyScan", target="pid", refused_rows=True),
    PluginSpec("memdiver.ssh_hostkeys.SSHHostKeys", feature="ssh"),
)

#: The six published reference captures of the secrets corpus (v1 4-level, v1 LA57, v2b, v2c, v2d, v2e).
REFERENCE_STEMS = {
    "v1": "ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic",
    "v1-la57": "ubuntu-24.04-secrets-x86-la57_6.8.0-136-generic",
    "v2b": "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
    "v2c": "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic",
    "v2d": "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic",
    "v2e": "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic",
}


@dataclass(frozen=True)
class Image:
    """One image: where it is, its ISF, its kernel and which target features it holds."""

    stem: str
    lime: Path
    isf: Path
    kernel: str                       # "6.8"
    label: str                        # table row label
    corpus: str                       # "image" | "secrets"
    features: Optional[FrozenSet[str]] = None  # None = no sidecar (image corpus: nothing)


# --------------------------------------------------------------------------- discovery

_NOT_X86_64 = re.compile(r"arm64|aarch64|i686|686|i386|-pae", re.I)
_KERNEL = re.compile(r"_(\d+)\.(\d+)")


def kernel_of(stem: str) -> str:
    """``major.minor`` of the kernel named in an image stem ('?' when it names none)."""
    match = _KERNEL.search(stem)
    return "%s.%s" % match.groups() if match else "?"


def _isf_for(directory: Path, stem: str) -> Optional[Path]:
    for suffix in (".isf.json", ".gt.isf.json"):
        if (directory / (stem + suffix)).is_file():
            return directory / (stem + suffix)
    return None


def discover_images(corpus_dir: Path) -> List[Image]:
    """Every x86_64 ``.lime`` of *corpus_dir* that has an ISF, sorted by (kernel, name)."""
    found = []
    for lime in sorted(corpus_dir.glob("*.lime")):
        stem = lime.name[:-len(".lime")]
        isf = _isf_for(corpus_dir, stem)
        if _NOT_X86_64.search(stem) or isf is None or "secrets" in stem:
            continue
        found.append(Image(stem, lime, isf, kernel_of(stem), "%s (%s)" % (kernel_of(stem), stem),
                           "image"))
    return sorted(found, key=lambda i: (tuple(int(p) if p.isdigit() else 0
                                              for p in i.kernel.split(".")), i.stem))


def sidecar_features(sidecar: Path) -> FrozenSet[str]:
    """Features of a ``memdiver-secrets-gt`` sidecar: its non-empty list sections (+ssh via siblings)."""
    data = json.loads(sidecar.read_text())
    present = {key for key, value in data.items() if isinstance(value, list) and value}
    if any(s.get("group") in ("dropbear", "openssh") for s in data.get("siblings", [])):
        present.add("ssh")
    return frozenset(present)


def discover_references(corpus_dir: Path, stems: Dict[str, str] = None) -> List[Image]:
    """The reference captures present in *corpus_dir* (those with .lime, ISF and sidecar)."""
    found = []
    for tag, stem in (stems or REFERENCE_STEMS).items():
        lime, sidecar = corpus_dir / (stem + ".lime"), corpus_dir / (stem + ".secrets.json")
        isf = _isf_for(corpus_dir, stem)
        if lime.is_file() and sidecar.is_file() and isf is not None:
            found.append(Image(stem, lime, isf, kernel_of(stem), "%s (%s)" % (kernel_of(stem), tag),
                               "secrets", sidecar_features(sidecar)))
    return found


# --------------------------------------------------------------------------- judging

TRACEBACK = re.compile(r"Traceback \(most recent call last\)")
#: Named refusals: our plugins' coded verdicts, and vol saying the image/ISF cannot serve the plugin.
REFUSAL_PATTERNS = (
    re.compile(r"error:[a-z0-9][a-z0-9_.-]*"),
    re.compile(r"unsupported[- ][^\n]{0,80}"),
    re.compile(r"[^\n]{0,60}\brefus(?:al|ed|es|ing)\b[^\n]{0,60}", re.I),
    re.compile(r"Unable to validate the plugin requirements[^\n]{0,120}"),
    re.compile(r"[^\n]{0,60}(?:not supported|no suitable address space|requires? kernel)[^\n]{0,60}", re.I),
)
VERDICT_COLUMNS = ("Proven", "Status", "Verified", "Verdict")
PROVEN_PREFIXES = ("oracle:", "derived-state:")


def is_proven_value(value: object) -> bool:
    """A row verdict that claims proof (``proven``, ``oracle:...``, ``derived-state:...``)."""
    return isinstance(value, str) and (value == "proven" or value.startswith(PROVEN_PREFIXES))


def proven_rows(rows: Iterable[dict]) -> List[dict]:
    """Rows whose verdict column claims ``proven``."""
    return [r for r in rows if any(is_proven_value(r.get(c)) for c in VERDICT_COLUMNS)]


def _error_verdict(row: dict) -> Optional[str]:
    for column in VERDICT_COLUMNS:
        value = row.get(column)
        if isinstance(value, str) and value.startswith("error:"):
            return value
    return None


def find_refusal(text: str) -> Optional[str]:
    """The first named refusal in *text*, trimmed, or ``None``."""
    for pattern in REFUSAL_PATTERNS:
        match = pattern.search(text or "")
        if match:
            return match.group(0).strip()[:140]
    return None


def refused_rows_reason(rows: Sequence[dict]) -> Optional[str]:
    """``code: detail`` when EVERY row is a ``Status == refused`` row (first row's reason), else ``None``."""
    if rows and all(r.get("Status") == "refused" for r in rows):
        return ("%s: %s" % (rows[0].get("Code", "?"), rows[0].get("Detail", "")))[:140]
    return None


def all_rows_refuse(rows: Sequence[dict]) -> Optional[str]:
    """The refusal named by EVERY row (a coded ``error:`` verdict each), else ``None``."""
    verdicts = [_error_verdict(r) for r in rows]
    return verdicts[0] if rows and all(verdicts) else None


@dataclass
class Verdict:
    status: str
    note: str = ""
    rows: int = 0
    proven: int = 0


def session_child_pids(pslist_rows: Sequence[dict]) -> FrozenSet[int]:
    """Pids of ``sshd``/``sshd-session`` processes whose parent is also one (an acquisition session)."""
    ssh_pids = {r["PID"] for r in pslist_rows if r.get("COMM") in SESSION_COMMS}
    return frozenset(r["PID"] for r in pslist_rows
                     if r.get("COMM") in SESSION_COMMS and r.get("PPID") in ssh_pids)


def _is_session_positive(plugin: PluginSpec, image: Image, proven: Sequence[dict],
                         session_pids: FrozenSet[int]) -> bool:
    """Every proven row belongs to an SSH-session child, on an image corpus that holds no planted secret."""
    return (plugin.session_positive and image.corpus == "image"
            and all(r.get("PID") in session_pids for r in proven))


def judge(run: Optional["sub.VolRun"], plugin: PluginSpec, image: Image,
          allowlist: FrozenSet[Tuple[str, str]] = PROVEN_ALLOWLIST,
          session_pids: FrozenSet[int] = frozenset()) -> Verdict:
    """The pass rule for one cell. ``run`` is ``None`` when the wall-clock ceiling was hit.

    ``session_pids``: the image's SSH-session child pids (:func:`session_child_pids`); empty when it has none.
    """
    if run is None:
        return Verdict(TIMEOUT, "wall-clock ceiling")
    if TRACEBACK.search(run.stderr_tail or ""):
        return Verdict(FAIL, "python traceback: " + _last_line(run.stderr_tail))
    proven = proven_rows(run.rows)
    verdict = Verdict(PASS, rows=len(run.rows), proven=len(proven))
    if run.returncode != 0:
        refusal = find_refusal(run.stderr_tail)
        return (Verdict(REFUSAL, refusal) if refusal
                else Verdict(FAIL, "exit %d: %s" % (run.returncode, _last_line(run.stderr_tail))))
    if proven and not _may_prove(plugin, image, allowlist):
        if _is_session_positive(plugin, image, proven, session_pids):
            return Verdict(POSITIVE, "%d proven row(s) from the live SSH acquisition session" % len(proven),
                           len(run.rows), len(proven))
        return Verdict(FAIL, "%d proven row(s) on an image without the target" % len(proven),
                       len(run.rows), len(proven))
    refusal = (all_rows_refuse(run.rows) or (plugin.refused_rows and refused_rows_reason(run.rows))
               or (not run.rows and find_refusal(run.stderr_tail)))
    if refusal:
        verdict.status, verdict.note = REFUSAL, refusal
    elif plugin.expect_rows and not run.rows:
        verdict.status, verdict.note = FAIL, SILENT_EMPTY
    return verdict


SILENT_EMPTY = "silent empty: exit 0, 0 rows, no refusal named"


def apply_row_floor(cells: List[dict], plugins: Sequence[PluginSpec]) -> int:
    """Re-judge stored ``pass`` cells of ``expect_rows`` plugins with 0 rows; returns how many flipped."""
    floor = {p.name for p in plugins if p.expect_rows}
    flipped = 0
    for cell in cells:
        if cell["status"] == PASS and cell["plugin"] in floor and cell["rows"] == 0:
            cell["status"], cell["note"] = FAIL, SILENT_EMPTY
            flipped += 1
    return flipped


def _may_prove(plugin: PluginSpec, image: Image, allowlist: FrozenSet[Tuple[str, str]]) -> bool:
    if (plugin.name, image.stem) in allowlist:
        return True
    return image.features is not None and plugin.feature is not None and plugin.feature in image.features


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").strip().splitlines() if ln.strip()]
    return lines[-1][:140] if lines else ""


def apply_known_limits(cells: List[dict], limits: Dict[str, str]) -> int:
    """Turn a silent-empty failure into a named refusal when *limits* explains the image
    (``{image-stem: why}``, e.g. "stock linux.pslist returns 0 rows"); returns how many."""
    turned = 0
    for cell in cells:
        why = limits.get(cell["image"])
        if why and cell["status"] == FAIL and cell["note"] == SILENT_EMPTY:
            cell["status"], cell["note"] = REFUSAL, "vol limitation: " + why
            turned += 1
    return turned


# --------------------------------------------------------------------------- results store

def cell_key(tree: str, image: Image, plugin: PluginSpec) -> str:
    return "|".join((tree, image.stem, plugin.name))


class ResultStore:
    """Load a JSON results file and replace it atomically after each update."""

    def __init__(self, path: Path) -> None:
        self.path, self._lock = path, threading.Lock()
        self.cells: Dict[str, dict] = {}
        self.pslists: Dict[str, List[dict]] = {}  # "tree|stem" -> pslist rows the selectors used
        if path.is_file():
            data = json.loads(path.read_text())
            self.cells = {c["key"]: c for c in data.get("cells", [])}
            self.pslists = data.get("pslists", {})

    def has(self, key: str) -> bool:
        return key in self.cells

    def add(self, cell: dict) -> None:
        with self._lock:
            self.cells[cell["key"]] = cell
            self._write()

    def add_pslist(self, key: str, rows: List[dict]) -> None:
        with self._lock:
            self.pslists[key] = rows
            self._write()

    def _write(self) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps({"cells": list(self.cells.values()), "pslists": self.pslists}, indent=1))
        os.replace(tmp, self.path)


# --------------------------------------------------------------------------- running

#: ``runner(plugin, image, tree)`` -> VolRun, or ``None`` on timeout. Injectable for tests. A runner MAY
#: also have ``session_pids(image, tree)`` -> the image's SSH-session child pids (see ``run_cell``).
Runner = Callable[[PluginSpec, Image, str], Optional["sub.VolRun"]]

PSLIST_FIELDS = ("PID", "PPID", "COMM")


class MatrixRunner:
    """Run Volatility with a per-image symbols directory and a per-tree, per-image cache.

    Save successful process listings for selectors and acquisition-session
    checks. A resumed matrix can retry listings that failed before.
    """

    def __init__(self, launchers: Dict[str, "sub.Vol3Launcher"], work: Path, timeout: int,
                 store: Optional[ResultStore] = None) -> None:
        self.launchers, self.work, self.timeout = launchers, work, timeout
        self.store = store or ResultStore(work / "pslists.json")
        self._failed_pslists: set = set()  # "tree|stem" whose pslist failed this session
        self.plugin_dirs = {"suite": REPO / "vol3plugins", "sample": REPO / "samples" / "plugins"}

    def _spec(self, plugin: PluginSpec, image: Image, tree: str, args: Sequence[str]):
        symbols = _symbol_dir(self.work, image)
        cache = self.work / ("cache-%s-%s" % (tree, image.stem))  # one vol cache per (tree, image)
        cache.mkdir(parents=True, exist_ok=True)
        return dataclasses.replace(
            sub.named_plugin_spec(plugin.name, image.lime, plugin_dirs=[self.plugin_dirs[plugin.where]],
                                  symbol_dirs=[symbols], plugin_args=args,
                                  output_dir=_out_dir(self.work, tree, image, plugin)),
            cache_path=str(cache))

    def pslist(self, image: Image, tree: str) -> List[dict]:
        """Return PID, PPID and command name from a successful process listing.

        Return an empty list when the listing fails or returns no rows.
        Only successful listings enter the persisted cache.
        """
        key = "%s|%s" % (tree, image.stem)
        if key in self.store.pslists:  # one pslist per (tree, image); a group's cells run in turn
            return self.store.pslists[key]
        if key not in self._failed_pslists:
            try:
                done = sub.run_vol(self.launchers[tree], self._spec(PluginSpec("linux.pslist.PsList"),
                                                                    image, tree, ()), timeout=self.timeout)
            except sub.subprocess.TimeoutExpired:
                done = None
            if done is not None and done.returncode == 0:
                self.store.add_pslist(key, [{k: r.get(k) for k in PSLIST_FIELDS} for r in done.rows])
                return self.store.pslists[key]
            # a timeout / failed run is not "no processes": never persisted, retried on resume
            self._failed_pslists.add(key)
        return []

    def session_pids(self, image: Image, tree: str) -> FrozenSet[int]:
        return session_child_pids(self.pslist(image, tree))

    def selector(self, plugin: PluginSpec, image: Image, tree: str) -> Tuple[str, ...]:
        """``--pid P`` / ``--comm C`` for a ``target`` plugin (empty when the image lists no userspace)."""
        value = pick_target(plugin.target, self.pslist(image, tree))
        return () if value is None else ("--" + plugin.target, value)

    def __call__(self, plugin: PluginSpec, image: Image, tree: str):
        args = tuple(plugin.args) + (self.selector(plugin, image, tree) if plugin.target else ())
        scratch = None
        if plugin.scratch_out_dir:  # a fresh dir the plugin may write into; never kept
            scratch = self.work / "extract" / tree / image.stem
            shutil.rmtree(scratch, ignore_errors=True)
            scratch.mkdir(parents=True)
            args += ("--out-dir", str(scratch))
        try:
            return sub.run_vol(self.launchers[tree], self._spec(plugin, image, tree, args), timeout=self.timeout)
        except sub.subprocess.TimeoutExpired:
            return None
        finally:
            if scratch is not None:
                shutil.rmtree(scratch, ignore_errors=True)


def make_runner(launchers: Dict[str, "sub.Vol3Launcher"], work: Path, timeout: int,
                store: Optional[ResultStore] = None) -> MatrixRunner:
    """The real runner (see :class:`MatrixRunner`); *store* persists its pslist rows with the results."""
    return MatrixRunner(launchers, work, timeout, store)


def pick_target(kind: str, rows: Sequence[dict]) -> Optional[str]:
    """The selector value for ``target`` *kind* from ``linux.pslist`` rows, or ``None`` (none userspace).

    Userspace = not pid 2 (``kthreadd``) and ``PPID`` not 2. ``pid``: the lowest such pid; ``comm``: the
    command with the most processes (at least two; ties broken by name).
    """
    user = [r for r in rows if isinstance(r.get("PID"), int) and r["PID"] >= 1
            and r["PID"] != 2 and r.get("PPID") != 2]
    if kind == "pid":
        return str(min(r["PID"] for r in user)) if user else None
    counts = Counter(row.get("COMM") or "" for row in user)
    groups = sorted(((-n, comm) for comm, n in counts.items() if n >= 2 and comm))
    return groups[0][1] if groups else None


def _symbol_dir(work: Path, image: Image) -> Path:
    return sub.isf_symbol_dir(image.isf, work / ("sym-" + image.stem))


def _out_dir(work: Path, tree: str, image: Image, plugin: PluginSpec) -> Path:
    directory = work / "out" / tree / image.stem / plugin.label
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _session_pids_if_needed(runner: Runner, run: Optional["sub.VolRun"], plugin: PluginSpec,
                            image: Image, tree: str) -> FrozenSet[int]:
    """The image's SSH-session pids, asked of the runner (a ``linux.pslist`` run) only when the cell
    could become ``P``: a ``session_positive`` plugin with proven rows on the image corpus."""
    sessions = getattr(runner, "session_pids", None)  # only a pslist-aware runner knows the sessions
    needed = (sessions is not None and plugin.session_positive and image.corpus == "image"
              and run is not None and proven_rows(run.rows))
    return sessions(image, tree) if needed else frozenset()


def run_cell(runner: Runner, plugin: PluginSpec, image: Image, tree: str,
             allowlist: FrozenSet[Tuple[str, str]] = PROVEN_ALLOWLIST) -> dict:
    """Run and judge one cell; the returned dict is the results-file record."""
    import time
    started = time.monotonic()
    try:
        run = runner(plugin, image, tree)
        verdict = judge(run, plugin, image, allowlist, _session_pids_if_needed(runner, run, plugin, image, tree))
        framework = getattr(run, "framework", None)
    except Exception as err:  # a runner crash is a failed cell, not a dead matrix
        run, verdict, framework = None, Verdict(FAIL, "runner error: %s: %s" % (type(err).__name__, err)), None
    return {"key": cell_key(tree, image, plugin), "tree": tree, "image": image.stem,
            "kernel": image.kernel, "label": image.label, "corpus": image.corpus,
            "plugin": plugin.name, "status": verdict.status, "note": verdict.note,
            "rows": verdict.rows, "proven": verdict.proven, "framework": framework,
            "seconds": round(time.monotonic() - started, 1),
            "stderr": "" if verdict.status in PASSING else (getattr(run, "stderr_tail", "") or "")[-1500:]}


def pending_groups(trees: Sequence[str], images: Sequence[Image], plugins: Sequence[PluginSpec],
                   store: ResultStore) -> List[Tuple[str, Image, List[PluginSpec]]]:
    """(tree, image, plugins still to run) per pair; a pair with nothing left is dropped."""
    groups = []
    for tree in trees:
        for image in images:
            todo = [p for p in plugins if not store.has(cell_key(tree, image, p))]
            if todo:
                groups.append((tree, image, todo))
    return groups


def run_matrix(trees: Sequence[str], images: Sequence[Image], plugins: Sequence[PluginSpec],
               runner: Runner, store: ResultStore, workers: int = MAX_WORKERS,
               allowlist: FrozenSet[Tuple[str, str]] = PROVEN_ALLOWLIST) -> int:
    """Run every missing cell and return the count.

    Each tree and image pair runs its plugins in sequence. The worker
    pool can run different pairs concurrently.
    """
    groups = pending_groups(trees, images, plugins, store)

    def work(group):
        tree, image, todo = group
        for plugin in todo:
            cell = run_cell(runner, plugin, image, tree, allowlist)
            store.add(cell)
            logger.info("%s %-6s %-46s %s %s", SYMBOL[cell["status"]], tree, image.stem,
                        plugin.label, cell["note"])
        return len(todo)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        return sum(pool.map(work, groups))


# --------------------------------------------------------------------------- report

def neutral_labels(cells: Sequence[dict]) -> List[dict]:
    """Copies of ``cells`` whose image-corpus labels are ``image N (kernel K)``, not the image stem.

    A stem names the image's distribution and build; a published report should not carry it.
    Numbering follows :func:`_ordered_labels`, so it is stable for one result set.
    """
    image_cells = [c for c in cells if c.get("corpus") == "image"]
    names = {label: "image %d (kernel %s)" % (n, next(c["kernel"] for c in image_cells if c["label"] == label))
             for n, label in enumerate(_ordered_labels(image_cells), 1)}
    return [dict(c, label=names[c["label"]]) if c.get("corpus") == "image" else c for c in cells]


def render_markdown(cells: Sequence[dict], plugins: Sequence[PluginSpec], show_stems: bool = False) -> str:
    """Per tree: a kernel x plugin table, then the per-cell notes of every non-pass cell.

    Image-corpus rows are labelled ``image N (kernel K)`` unless ``show_stems`` is true.
    """
    if not show_stems:
        cells = neutral_labels(cells)
    out: List[str] = []
    for tree in sorted({c["tree"] for c in cells}):
        mine = [c for c in cells if c["tree"] == tree]
        versions = sorted({c["framework"] for c in mine if c.get("framework")})
        out += ["### %s (%s)" % (tree, ", ".join(versions) or "version unknown"), ""]
        out += _table(mine, plugins) + [""] + _notes(mine)
    out += ["Legend: ✓ pass, P positive (proven row of a live SSH acquisition session; counts as a pass), "
            "R named refusal, ✗ fail, T timeout, - not run."]
    return "\n".join(out) + "\n"


def _table(cells: Sequence[dict], plugins: Sequence[PluginSpec]) -> List[str]:
    labels = _ordered_labels(cells)
    header = "| Kernel | " + " | ".join(p.label.replace("memdiver.", "").replace("linux.", "")
                                        for p in plugins) + " |"
    lines = [header, "|" + "---|" * (len(plugins) + 1)]
    for label in labels:
        row = {c["plugin"]: c for c in cells if c["label"] == label}
        marks = [SYMBOL[row[p.name]["status"]] if p.name in row else "-" for p in plugins]
        lines.append("| %s | %s |" % (label, " | ".join(marks)))
    return lines


def _ordered_labels(cells: Sequence[dict]) -> List[str]:
    def order(label_cell):
        kernel = label_cell["kernel"]
        return (tuple(int(p) if p.isdigit() else 0 for p in kernel.split(".")), label_cell["label"])
    seen = {}
    for cell in sorted(cells, key=order):
        seen.setdefault(cell["label"], cell)
    return list(seen)


def _notes(cells: Sequence[dict]) -> List[str]:
    notes = ["- %s %s / %s: %s" % (SYMBOL[c["status"]], c["label"], c["plugin"].split(".")[-1], c["note"])
             for c in cells if c["status"] != PASS and c["note"]]
    return sorted(notes) + [""] if notes else []


def summarise(cells: Sequence[dict]) -> Dict[str, Dict[str, int]]:
    """{plugin: {status: count}} over *cells*."""
    totals: Dict[str, Dict[str, int]] = {}
    for cell in cells:
        bucket = totals.setdefault(cell["plugin"], {PASS: 0, POSITIVE: 0, REFUSAL: 0, FAIL: 0, TIMEOUT: 0})
        bucket[cell["status"]] += 1
    return totals


# --------------------------------------------------------------------------- cli

def resolve_launchers(trees: Sequence[str]) -> Dict[str, "sub.Vol3Launcher"]:
    """Launchers for the requested trees, from the environment; a missing tree is an error."""
    found = {}
    for tree in trees:
        if tree == "stock":
            beside = Path(sys.executable).with_name("vol")
            path = os.environ.get("MEMDIVER_VOL3_VOL") or (str(beside) if beside.is_file() else None)
            python = None
        else:
            path, python = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY"), os.environ.get("MEMDIVER_VOL3_ALT_PYTHON")
        launcher = sub.resolve_launcher(vol_bin=path, vol_python=python) if path else None
        if launcher is None:
            raise SystemExit("vol tree %r not found (set %s)" % (tree, "MEMDIVER_VOL3_VOL" if tree == "stock"
                                                                  else "MEMDIVER_VOL3_ALT_VOL_PY"))
        found[tree] = launcher
    return found


def select(items: Sequence, needles: Sequence[str], text: Callable) -> List:
    return [i for i in items if not needles or any(n in text(i) for n in needles)]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--corpus", choices=("image", "secrets", "both"), default="both")
    parser.add_argument("--trees", default="stock", help="comma list of stock,alt")
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--work", type=Path, required=True, help="private scratch dir (caches, outputs)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--workers", type=int, default=MAX_WORKERS)
    parser.add_argument("--plugin", action="append", default=[], help="substring filter (repeatable)")
    parser.add_argument("--extra", action="store_true",
                        help="also run EXTRA_PLUGINS (sibling_diff, extract, keyscan, ssh_hostkeys); "
                             "default columns unchanged")
    parser.add_argument("--image", action="append", default=[], help="substring filter (repeatable)")
    parser.add_argument("--allowlist", type=Path, help="JSON list of [plugin, image-stem] allowed to prove")
    parser.add_argument("--known-limits", type=Path,
                        help="JSON {image-stem: why} explaining silent-empty cells (a vol limitation)")
    parser.add_argument("--show-stems", action="store_true",
                        help="label image rows with the image stem (default: 'image N (kernel K)')")
    parser.add_argument("--report-only", action="store_true", help="render the markdown, run nothing")
    return parser


def collect_images(corpus: str) -> List[Image]:
    images: List[Image] = []
    for kind, env, find in (("image", "MEMDIVER_IMAGE_CORPUS", discover_images),
                            ("secrets", "MEMDIVER_SECRETS_CORPUS", discover_references)):
        if corpus in (kind, "both") and os.environ.get(env):
            images += find(Path(os.environ[env]))
    return images


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    plugins = select(DEFAULT_PLUGINS + (EXTRA_PLUGINS if args.extra else ()), args.plugin, lambda p: p.name)
    images = select(collect_images(args.corpus), args.image, lambda i: i.stem)
    trees = [t for t in args.trees.split(",") if t]
    allowlist = PROVEN_ALLOWLIST | frozenset(
        tuple(x) for x in (json.loads(args.allowlist.read_text()) if args.allowlist else []))
    args.work.mkdir(parents=True, exist_ok=True)
    store = ResultStore(args.results)
    if not args.report_only:
        runner = make_runner(resolve_launchers(trees), args.work, args.timeout, store)
        ran = run_matrix(trees, images, plugins, runner, store, args.workers, allowlist)
        logger.info("ran %d cell(s); %d total in %s", ran, len(store.cells), args.results)
    apply_row_floor(list(store.cells.values()), plugins)
    if args.known_limits:
        apply_known_limits(list(store.cells.values()), json.loads(args.known_limits.read_text()))
    report = render_markdown(list(store.cells.values()), plugins, args.show_stems)
    if args.markdown:
        args.markdown.write_text(report)
    print(report)
    return 1 if any(c["status"] in (FAIL, TIMEOUT) for c in store.cells.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
