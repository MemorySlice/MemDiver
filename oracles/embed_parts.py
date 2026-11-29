"""Inline only the parts of a primitive module that a plugin can reach, each part pinned.

A primitive (``vol3plugins/linux/secrets/<name>.py``) is a library: ``aes`` carries
XTS, GCM, SIV, CBC and CMAC beside the key schedule, yet an AES key-schedule proof
calls four of its functions. :func:`minimal_primitive_text` keeps every top-level
statement of the module except the function and class definitions nothing can
reach: a definition is reachable when an identifier of the plugin's OTHER code
(the oracle modules, the other primitives, the inline runtime, the plugin
templates -- every name, attribute and identifier-shaped string literal, so
``getattr(mod, "name")`` counts) or of an already-kept statement names it. A
module that inspects its own namespace (``globals()``, ``sys.modules``,
``__dict__``) is never cut.

Pinning. A cut module is the concatenation of verbatim line ranges of the
repository file; each range is preceded by one header line::

    # memdiver part aes.py:155-241 sha256=<64 hex>

whose hash is that of lines 155-241 of ``aes.py`` exactly
(``sed -n '155,241p' aes.py | sha256sum``). :func:`verify_parts` re-checks every
range of a cut block against a primitives directory, so drift of any embedded
line is detected; the block's own begin/end marker hash still covers the whole
cut text, which is what ``load_inlined`` re-checks before executing it.

Standard library only (it runs at render time, not inside a plugin).
"""
from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

#: Start of a part header line inside a cut primitive block.
PART_PREFIX = "# memdiver part "
_PART_HEADER = re.compile(r"# memdiver part (\S+):(\d+)-(\d+) sha256=([0-9a-f]{64})\n\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DROPPABLE = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
#: Text that means a module looks itself up by name at run time: never cut it.
_SELF_INSPECTION = ("globals()", "sys.modules", "__dict__", "vars()")


def consumer_names(texts: Iterable[str]) -> Set[str]:
    """Every identifier the consuming *texts* could use to reach a primitive's definition.

    Parsable Python contributes its names, attributes and identifier-shaped string
    literals; text that does not parse (a template with placeholders) contributes every
    identifier-shaped token, so a template can only make a module keep more.
    """
    names: Set[str] = set()
    for text in texts:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            names.update(_IDENTIFIER.findall(text))
            continue
        names.update(_node_names(tree))
    return names


def _node_names(node: ast.AST) -> Set[str]:
    names: Set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.add(sub.attr)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and sub.value.isidentifier():
            names.add(sub.value)
    return names


def _is_docstring_or_all(node: ast.stmt) -> bool:
    """A statement whose names are no execution dependency (docstring, ``__all__``)."""
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return isinstance(node.value.value, str)
    targets = node.targets if isinstance(node, ast.Assign) else []
    return any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets)


def reachable_statements(text: str, used: Set[str]) -> List[bool]:
    """Per top-level statement of *text*: kept (True) or unreachable (False)."""
    body = ast.parse(text).body
    if any(marker in text for marker in _SELF_INSPECTION):
        return [True] * len(body)
    kept = [not isinstance(node, _DROPPABLE) for node in body]
    wanted = set(used)
    for node, keep in zip(body, kept):
        if keep and not _is_docstring_or_all(node):
            wanted |= _node_names(node)
    changed = True
    while changed:
        changed = False
        for index, node in enumerate(body):
            if not kept[index] and node.name in wanted:  # type: ignore[attr-defined]
                kept[index], changed = True, True
                wanted |= _node_names(node)
    return kept


def _statement_spans(text: str) -> List[Tuple[int, int]]:
    """1-based inclusive line span per top-level statement, leading comments included.

    The spans tile the file: concatenating them all restores *text* exactly.
    """
    body = ast.parse(text).body
    total = len(text.splitlines())
    spans, previous_end = [], 0
    for index, node in enumerate(body):
        end = total if index == len(body) - 1 else int(node.end_lineno or node.lineno)
        spans.append((previous_end + 1, end))
        previous_end = end
    return spans


def _merged_ranges(spans: Sequence[Tuple[int, int]], kept: Sequence[bool]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for (start, end), keep in zip(spans, kept):
        if not keep:
            continue
        if ranges and ranges[-1][1] == start - 1:
            ranges[-1] = (ranges[-1][0], end)
        else:
            ranges.append((start, end))
    return ranges


def part_header(file_name: str, start: int, end: int, text: str) -> str:
    """The header line pinning lines *start*-*end* (their verbatim *text*) of *file_name*."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return f"{PART_PREFIX}{file_name}:{start}-{end} sha256={digest}\n"


def minimal_primitive_text(file_name: str, text: str, used: Set[str]) -> Optional[str]:
    """The cut, part-pinned text of a primitive, or ``None`` when nothing can be cut."""
    if any(line.startswith(PART_PREFIX) for line in text.splitlines()):
        return None  # a line that reads as a part header: the cut would not parse back
    kept = reachable_statements(text, used)
    if all(kept):
        return None
    lines = text.splitlines(True)
    out = []
    for start, end in _merged_ranges(_statement_spans(text), kept):
        chunk = "".join(lines[start - 1:end])
        out.append(part_header(file_name, start, end, chunk) + chunk)
    return "".join(out)


def split_parts(block_text: str) -> Optional[List[Tuple[str, int, int, str, str]]]:
    """``[(file, start, end, sha256, text)]`` of a cut block, ``None`` for a whole module.

    A cut block holds nothing outside its parts; text before the first header (or a
    malformed header) makes it unparsable as parts, reported as ``[]``.
    """
    if not block_text.startswith(PART_PREFIX):
        return None
    parts: List[Tuple[str, int, int, str, str]] = []
    for line in block_text.splitlines(True):
        if line.startswith(PART_PREFIX):
            match = _PART_HEADER.match(line)
            if match is None:
                return []
            parts.append((match.group(1), int(match.group(2)), int(match.group(3)),
                          match.group(4), ""))
        else:
            name, start, end, sha, body = parts[-1]
            parts[-1] = (name, start, end, sha, body + line)
    return parts


def verify_parts(block_text: str, primitives_dir: Path) -> List[str]:
    """Problems of a cut block against the repository files in *primitives_dir* (none: pinned).

    Each part must hash to its header, equal the header's line range of the file today,
    and the ranges must be ascending and disjoint. A whole-module block yields no problem
    here (its marker hash is the file's sha256, checked elsewhere).
    """
    parts = split_parts(block_text)
    if parts is None:
        return []
    if not parts:
        return ["malformed part header"]
    problems: List[str] = []
    previous_end = 0
    for name, start, end, sha, body in parts:
        where = f"{name}:{start}-{end}"
        if start <= previous_end or end < start:
            problems.append(f"{where}: ranges overlap or run backwards")
        previous_end = end
        if hashlib.sha256(body.encode("utf-8")).hexdigest() != sha:
            problems.append(f"{where}: text does not match its sha256")
        path = Path(primitives_dir) / name
        if not path.is_file():
            problems.append(f"{where}: {path} is missing")
            continue
        current = "".join(path.read_text(encoding="utf-8").splitlines(True)[start - 1:end])
        if current != body:
            problems.append(f"{where}: the repository lines changed since the plugin was rendered")
    return problems


__all__ = [
    "PART_PREFIX", "consumer_names", "minimal_primitive_text", "part_header",
    "reachable_statements", "split_parts", "verify_parts",
]
