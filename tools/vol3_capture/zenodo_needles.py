"""Needles, anchors and context-checked matching for same-length redaction of large images (stdlib).

The needle VALUES never live in the repository: they are read from a private file passed by path
(``load_needles``) and nothing here prints them; reports carry labels, categories and counts only.

Two needle files are understood:

* a text file: one needle per non-empty line (``#`` starts a comment), matched case-insensitively
  as ASCII and UTF-16LE and overwritten with the ``redacted`` filler;
* a JSON file (schema ``memdiver-redaction-needles/1``)::

      {"needles": [{"label": "...", "category": "identity", "text": "...", "replacement": "...",
                    "fold": true, "encodings": ["ascii", "utf16le"], "rule": {...}},
                   {"label": "...", "category": "secret", "hex": "..."}],
       "ranges": [{"file": "image.raw", "start": 0, "end": 16, "label": "..."}]}

  ``replacement`` (same length) is applied case-preserving; without it the bytes get the
  position-relative ``redacted`` filler. ``rule`` restricts a match by its context:
  ``pred_not`` / ``succ_not`` list character classes (``word``, ``digit`` or literal characters)
  the neighbouring character must NOT be; ``after_any`` / ``before_any`` list texts of which one
  must follow / precede the match (case-insensitive). ``ranges`` are arbitrary byte ranges of one
  file that are overwritten with the filler.

A needle longer than ``EXACT_MAX`` bytes is matched as a TRUNCATED COPY: 32-byte anchors every
``STRIDE`` bytes find any surviving piece, which is then extended byte by byte in both directions
while it still equals the needle.

Anchors are located with ripgrep when it is on PATH (``rg -a -o -b``; two traps avoided: ``-r ''``
makes the reported offsets wrong after the first match on a line, and a pattern holding a newline
byte only matches with ``-U``) and with Python ``re`` otherwise; both give the same offsets.
"""

from __future__ import annotations

import collections
import json
import mmap
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ANCHOR = 32
EXACT_MAX = 48
STRIDE = 256
MIN_PIECE = 8
FILL = b"redacted"
NEEDLE_SCHEMA = "memdiver-redaction-needles/1"
CHAR_CLASSES = {
    "word": frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"),
    "digit": frozenset(b"0123456789"),
}
ENCODINGS = {"ascii": "latin-1", "utf16le": "utf-16-le"}


@dataclass(eq=False)
class Needle:
    """One byte pattern to find (``data`` is lower-cased when ``fold``)."""

    nid: int
    label: str
    category: str
    enc: str                       # ascii | utf16le | bin
    data: bytes
    fold: bool = False
    rule: dict = field(default_factory=dict)
    replacement: str | None = None
    original: str | None = None    # the text ``replacement`` replaces (for case preservation)

    @property
    def mode(self) -> str:
        return "exact" if len(self.data) <= EXACT_MAX or self.replacement is not None else "extend"


@dataclass
class NeedleSet:
    needles: list = field(default_factory=list)
    ranges: list = field(default_factory=list)       # [{"file", "start", "end", "label"}]

    def add(self, **kw) -> Needle:
        needle = Needle(nid=len(self.needles), **kw)
        self.needles.append(needle)
        return needle

    def extend(self, other: "NeedleSet") -> None:
        for n in other.needles:
            self.add(label=n.label, category=n.category, enc=n.enc, data=n.data, fold=n.fold,
                     rule=n.rule, replacement=n.replacement, original=n.original)
        self.ranges.extend(other.ranges)


# --------------------------------------------------------------------------- loading


def _encode(text: str, enc: str) -> bytes:
    return text.encode(ENCODINGS[enc])


def add_text_needle(ns: NeedleSet, label: str, text: str, category: str = "identity", fold: bool = True,
                    encodings=("ascii", "utf16le"), rule=None, replacement=None) -> None:
    """Add ``text`` in each encoding (lower-cased when ``fold``)."""
    if replacement is not None and len(replacement) != len(text):
        raise ValueError("needle %s: replacement must have the same length" % label)
    for enc in encodings:
        data = _encode(text.lower() if fold else text, enc)
        ns.add(label=label, category=category, enc=enc, data=data, fold=fold, rule=dict(rule or {}),
               replacement=replacement, original=text if replacement is not None else None)


def _needles_from_text(path: Path) -> NeedleSet:
    ns = NeedleSet()
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        text = line.strip()
        if text and not text.startswith("#"):
            add_text_needle(ns, "%s:%d" % (Path(path).name, number), text)
    return ns


def _needles_from_json(path: Path) -> NeedleSet:
    spec = json.loads(Path(path).read_text())
    if spec.get("schema", NEEDLE_SCHEMA) != NEEDLE_SCHEMA:
        raise ValueError("%s: unknown needle schema" % path)
    ns = NeedleSet()
    for i, entry in enumerate(spec.get("needles") or []):
        label = entry.get("label") or "%s#%d" % (Path(path).name, i)
        category = entry.get("category", "identity")
        if "hex" in entry:
            ns.add(label=label, category=category, enc="bin", data=bytes.fromhex(entry["hex"]))
            continue
        add_text_needle(ns, label, entry["text"], category, bool(entry.get("fold", True)),
                        tuple(entry.get("encodings") or ("ascii", "utf16le")), entry.get("rule"),
                        entry.get("replacement"))
    for r in spec.get("ranges") or []:
        if int(r["end"]) <= int(r["start"]):
            raise ValueError("%s: empty range %s" % (path, r.get("label")))
        ns.ranges.append({"file": r["file"], "start": int(r["start"]), "end": int(r["end"]),
                          "label": r.get("label", "range")})
    return ns


def load_needles(paths) -> NeedleSet:
    """Every needle of the given private files (``.json`` spec or one-needle-per-line text)."""
    ns = NeedleSet()
    for path in paths:
        path = Path(path)
        ns.extend(_needles_from_json(path) if path.suffix == ".json" else _needles_from_text(path))
    return ns


def host_path_needles(ns: NeedleSet, host_paths) -> NeedleSet:
    """Add each host path as a case-insensitive ASCII + UTF-16LE needle (category ``host_path``)."""
    for i, p in enumerate(host_paths):
        add_text_needle(ns, "host_path#%d" % i, str(p), category="host_path")
    return ns


# --------------------------------------------------------------------------- anchors


def _longest_piece(data: bytes):
    """``(pos, piece)``: the longest newline-free piece of ``data``."""
    best, pos = None, 0
    for piece in data.split(b"\n"):
        if best is None or len(piece) > len(best[1]):
            best = (pos, piece)
        pos += len(piece) + 1
    return best


def _extend_anchor_starts(needle: Needle) -> list:
    """Starts of the 32-byte anchors of a long needle: every STRIDE bytes plus the tail, each slid
    forward (by whole UTF-16 units) off a newline when it can be."""
    data, step = needle.data, 2 if needle.enc == "utf16le" else 1
    starts = []
    for s in list(range(0, len(data) - ANCHOR + 1, STRIDE)) + [len(data) - ANCHOR]:
        chosen = s
        for d in range(0, 64, step):
            s2 = min(s + d, len(data) - ANCHOR)
            if b"\n" not in data[s2:s2 + ANCHOR]:
                chosen = s2
                break
        starts.append(chosen)
    return sorted(set(starts))


def build_anchors(needles) -> dict:
    """``{(fold, anchor bytes): [(nid, position of the anchor in the needle)]}``."""
    anchors = collections.defaultdict(list)
    for n in needles:
        if n.mode == "exact":
            pos, piece = _longest_piece(n.data) if b"\n" in n.data else (0, n.data)
            if len(piece) < MIN_PIECE and len(piece) < len(n.data):
                pos, piece = 0, n.data                 # too short to anchor alone: keep the newline
            anchors[(n.fold, piece)].append((n.nid, pos))
        else:
            for s in _extend_anchor_starts(n):
                anchors[(n.fold, n.data[s:s + ANCHOR])].append((n.nid, s))
    return dict(anchors)


def rg_escape(data: bytes, fold: bool) -> str:
    """Byte-literal ripgrep pattern (``(?-u:...)``); ASCII letters/digits stay literal when folded
    so ``-i`` applies to them."""
    out = []
    for c in data:
        ch = chr(c)
        out.append(ch if fold and c < 128 and ch.isalnum() else "\\x%02x" % c)
    return "(?-u:" + "".join(out) + ")"


# --------------------------------------------------------------------------- locating


def _rg_offsets(paths, patterns, fold: bool, multiline: bool) -> dict:
    """``{path: [offsets]}`` of every pattern match ripgrep reports (values never leave the pipe)."""
    if not patterns:
        return {}
    with tempfile.TemporaryDirectory(prefix="zenodo-needles-") as tmp:
        os.chmod(tmp, 0o700)
        pats = Path(tmp) / "patterns.txt"
        fd = os.open(pats, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("".join(p + "\n" for p in patterns))
        cmd = ["rg", "--no-config", "-a", "-o", "-b", "-N", "--with-filename", "--null",
               "--no-ignore", "--hidden", "-f", str(pats)]
        cmd += ["-i"] if fold else ["-s"]
        cmd += ["-U"] if multiline else []
        proc = subprocess.run(cmd + ["--"] + [str(p) for p in paths], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=dict(os.environ, LC_ALL="C"))
    if proc.returncode not in (0, 1):
        raise RuntimeError("rg failed (rc %d): %s" % (proc.returncode, proc.stderr[:300].decode("replace")))
    out = collections.defaultdict(list)
    for line in proc.stdout.split(b"\n"):
        name, sep, rest = line.partition(b"\0")
        m = re.match(rb"(\d+):", rest) if sep else None
        if m:
            out[os.fsdecode(name)].append(int(m.group(1)))
    return out


def _py_offsets(paths, anchors, fold: bool) -> dict:
    """The same offsets as ``_rg_offsets`` with Python ``re`` (leftmost-longest-first alternation)."""
    if not anchors:
        return {}
    alts = sorted(anchors, key=len, reverse=True)
    pattern = re.compile(b"|".join(re.escape(a) for a in alts), re.IGNORECASE if fold else 0)
    out = {}
    for path in paths:
        if os.path.getsize(path) == 0:
            continue
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            offs = [m.start() for m in pattern.finditer(mm)]
        if offs:
            out[str(path)] = offs
    return out


def locate(paths, anchors: dict, engine: str = "auto") -> dict:
    """``{path: {fold: sorted anchor offsets}}`` over every file in ``paths``."""
    engine = ("rg" if shutil.which("rg") else "python") if engine == "auto" else engine
    found = collections.defaultdict(lambda: {False: [], True: []})
    for fold in (False, True):
        keys = sorted((k for f, k in anchors if f == fold), key=len, reverse=True)
        if engine == "rg":
            plain = [rg_escape(k, fold) for k in keys if b"\n" not in k]
            multi = [rg_escape(k, fold) for k in keys if b"\n" in k]
            results = (_rg_offsets(paths, plain, fold, False), _rg_offsets(paths, multi, fold, True))
        else:
            results = (_py_offsets(paths, keys, fold),)
        for res in results:
            for path, offs in res.items():
                found[path][fold].extend(offs)
    for per in found.values():
        for fold in per:
            per[fold] = sorted(set(per[fold]))
    return dict(found)


# --------------------------------------------------------------------------- matching


def char_at(buf, off: int, enc: str):
    """The character code at ``off`` (None outside the buffer or not an ASCII UTF-16 unit)."""
    if off < 0 or off >= len(buf):
        return None
    if enc == "utf16le" and (off + 1 >= len(buf) or buf[off + 1] != 0):
        return None
    return buf[off]


def _in_class(c, cls: str) -> bool:
    if c is None:
        return False
    return c in CHAR_CLASSES[cls] if cls in CHAR_CLASSES else c in cls.encode("latin-1")


def rule_ok(buf, start: int, n: int, enc: str, rule: dict) -> bool:
    """Does the match ``buf[start:start+n]`` satisfy the needle's context ``rule``?"""
    if not rule:
        return True
    w = 2 if enc == "utf16le" else 1
    pred, succ = char_at(buf, start - w, enc), char_at(buf, start + n, enc)
    if any(_in_class(pred, c) for c in rule.get("pred_not", ())):
        return False
    if any(_in_class(succ, c) for c in rule.get("succ_not", ())):
        return False
    after, before = rule.get("after_any") or [], rule.get("before_any") or []
    if not after and not before:
        return True
    codec = ENCODINGS.get(enc, "latin-1")
    span = max([len(t) for t in after + before] + [1]) * w
    text_after = bytes(buf[start + n:start + n + span]).decode(codec, "replace").lower()
    text_before = bytes(buf[max(0, start - span):start]).decode(codec, "replace").lower()
    return any(text_after.startswith(t.lower()) for t in after) or \
        any(text_before.endswith(t.lower()) for t in before)


def case_like(found: str, old: str, new: str) -> str:
    """``new`` spelled in the case of ``found`` (a case-insensitive match of ``old``)."""
    letters = [c for c in found if c.isalpha()]
    mode = "lower" if letters and all(c.islower() for c in letters) else \
        "upper" if letters and all(c.isupper() for c in letters) else "mixed"
    out = []
    for o, co, cn in zip(found, old, new):
        if co.lower() == cn.lower():
            out.append(o)
        elif o.isalpha():
            out.append(cn.upper() if o.isupper() else cn.lower())
        else:
            out.append(cn.lower() if mode == "lower" else cn.upper() if mode == "upper" else cn)
    return "".join(out)


def filler(enc: str, start_index: int, n: int) -> bytes:
    """Position-relative filler: byte i of the needle becomes FILL[i % 8] (UTF-16 keeps parity)."""
    pat = FILL.decode().encode("utf-16-le") if enc == "utf16le" else FILL
    return bytes(pat[(start_index + i) % len(pat)] for i in range(n))


def _exact_patch(buf, needle: Needle, start: int):
    got = bytes(buf[start:start + len(needle.data)])
    if (got.lower() if needle.fold else got) != needle.data:
        return None
    if needle.replacement is None:
        return filler(needle.enc, 0, len(got))
    codec = ENCODINGS[needle.enc]
    return case_like(got.decode(codec), needle.original, needle.replacement).encode(codec)


def _extend_patch(buf, needle: Needle, start: int, pos: int):
    """``(lo, filler)`` of the longest run around the anchor that still equals the needle."""
    data = needle.data
    if start + pos < 0 or bytes(buf[start + pos:start + pos + ANCHOR]) != data[pos:pos + ANCHOR]:
        return None
    lo = pos
    while lo > 0 and start + lo - 1 >= 0 and buf[start + lo - 1] == data[lo - 1]:
        lo -= 1
    hi = pos + ANCHOR
    while hi < len(data) and start + hi < len(buf) and buf[start + hi] == data[hi]:
        hi += 1
    return lo, filler(needle.enc, lo, hi - lo)


def match_hits(buf, needles, anchors: dict, offsets: dict):
    """Turn anchor offsets into verified patches ``[(start, new bytes, nid)]`` and a Counter of
    out-of-context rejections per ``(label, enc)``. ``offsets`` is ``{fold: [offsets]}``."""
    by_fold = {False: {}, True: {}}
    for (fold, key), refs in anchors.items():
        by_fold[fold][key] = refs
    lengths = {f: sorted({len(k) for k in d}, reverse=True) for f, d in by_fold.items()}
    patches, rejected = {}, collections.Counter()
    for fold in (False, True):
        for off in offsets.get(fold, ()):
            for ln in lengths[fold]:
                key = bytes(buf[off:off + ln])
                for nid, pos in by_fold[fold].get(key.lower() if fold else key, ()):
                    _match_one(buf, needles[nid], off - pos, pos, patches, rejected)
    return sorted(patches.values(), key=lambda p: (p[0], p[2])), rejected


def _match_one(buf, needle: Needle, start: int, pos: int, patches: dict, rejected) -> None:
    """``start`` may be negative for a truncated copy whose missing head lies before the file."""
    if needle.mode == "exact":
        if start < 0:
            return
        new = _exact_patch(buf, needle, start)
        if new is None:
            return
        if not rule_ok(buf, start, len(new), needle.enc, needle.rule):
            rejected[(needle.label, needle.enc)] += 1
            return
        patches[(start, needle.nid)] = (start, new, needle.nid)
        return
    found = _extend_patch(buf, needle, start, pos)
    if found:
        lo, new = found
        patches[(start + lo, needle.nid)] = (start + lo, new, needle.nid)


def find_patches(path, ns: NeedleSet, engine: str = "auto", anchors=None, offsets=None):
    """Patches and out-of-context rejections of one file (read-only, memory-mapped)."""
    anchors = anchors if anchors is not None else build_anchors(ns.needles)
    if offsets is None:
        offsets = locate([path], anchors, engine).get(str(path), {})
    if not any(offsets.values()) or os.path.getsize(path) == 0:
        return [], collections.Counter()
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        return match_hits(mm, ns.needles, anchors, offsets)


def range_patches(ns: NeedleSet, path) -> list:
    """The ``ranges`` of the needle file that name this file, as filler patches (nid -1)."""
    name = Path(path).name
    return [(r["start"], filler("ascii", 0, r["end"] - r["start"]), -1)
            for r in ns.ranges if r["file"] == name]


def summarise(patches, needles) -> dict:
    """Value-free counts: ``{"category|label|enc": n}``."""
    counts = collections.Counter()
    for _start, _new, nid in patches:
        n = needles[nid] if nid >= 0 else None
        counts["%s|%s|%s" % ((n.category, n.label, n.enc) if n else ("range", "range", "bin"))] += 1
    return dict(sorted(counts.items()))
