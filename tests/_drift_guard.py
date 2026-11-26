"""Read and compare shared vocabulary across interfaces.

Every guard compares a hand-copied vocabulary against its canonical owner. Two
rules are common to all of them and live here so they are written once:

* **Shrink-only known gaps.** A gap that exists TODAY is named in an explicit
  ``KNOWN_GAPS`` set (with a reason) inside the test module. The suite stays
  green, but :func:`assert_gaps` enforces both directions: a NEW gap fails, and
  a known gap that has since been fixed ALSO fails until its entry is removed,
  so the baseline can only shrink.
* **Source-text readers** for the TypeScript mirrors (there is no build step
  wiring the TS to Python), the en locale files, and the argparse tree.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Dict, Iterable, Iterator, Set, Tuple

REPO = Path(__file__).resolve().parents[1]
FRONTEND_SRC = REPO / "frontend" / "src"
EN_LOCALES = FRONTEND_SRC / "i18n" / "locales" / "en"

#: Regenerate every interface snapshot with this variable set to ``1``.
UPDATE_SNAPSHOTS_ENV = "MEMDIVER_UPDATE_SNAPSHOTS"


def assert_gaps(actual: Set, known: Set, what: str) -> None:
    """Fail on a new gap AND on a known gap that is no longer real."""
    new = sorted(map(str, actual - known))
    assert not new, f"{what}: NEW drift (fix it, or add a KNOWN_GAPS entry with a reason): {new}"
    fixed = sorted(map(str, known - actual))
    assert not fixed, (
        f"{what}: these KNOWN_GAPS entries are fixed -- delete them so the baseline shrinks: {fixed}"
    )


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def quoted_tokens(text: str) -> Set[str]:
    """Every ``"token"`` / ``'token'`` made of word characters in ``text``."""
    return set(re.findall(r"""["']([A-Za-z0-9_\-]+)["']""", text))


def ts_declaration_tokens(path: Path, anchor_regex: str) -> Set[str]:
    """Quoted tokens of the TS declaration that starts at ``anchor_regex``.

    The declaration runs to the first ``;`` at bracket depth 0 (so a ``[...]``
    array literal or a multi-line union is read whole).
    """
    source = read_text(path)
    match = re.search(anchor_regex, source)
    assert match, f"{path.name}: no declaration matching {anchor_regex!r}"
    depth, end = 0, len(source)
    for i in range(match.end(), len(source)):
        ch = source[i]
        if ch in "[({":
            depth += 1
        elif ch in "])}":
            depth -= 1
        elif ch == ";" and depth <= 0:
            end = i
            break
    return quoted_tokens(source[match.end():end])


def en_locale(namespace: str) -> dict:
    return json.loads(read_text(EN_LOCALES / f"{namespace}.json"))


def locale_keys(node, prefix: str = "") -> Set[str]:
    """Dotted path of every leaf of a locale object."""
    if not isinstance(node, dict):
        return {prefix}
    out: Set[str] = set()
    for key, value in node.items():
        out |= locale_keys(value, f"{prefix}.{key}" if prefix else key)
    return out


def locale_child_names(namespace: str, dotted: str) -> Set[str]:
    """Names directly under ``dotted`` in an en namespace (empty if absent)."""
    node = en_locale(namespace)
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return set()
        node = node[part]
    return set(node) if isinstance(node, dict) else set()


# -- argparse tree --------------------------------------------------------------


def iter_cli_actions(
    parser: argparse.ArgumentParser, path: Tuple[str, ...] = ()
) -> Iterator[Tuple[Tuple[str, ...], argparse.Action]]:
    """Yield ``(command path, action)`` for every action, recursing into subparsers."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield from iter_cli_actions(sub, path + (name,))
        else:
            yield path, action


def cli_choice_sets(option: str) -> Dict[str, Set[str]]:
    """``{"cmd sub": {choices}}`` for every CLI action spelled ``option`` with choices."""
    from memdiver.cli.main import build_parser

    found: Dict[str, Set[str]] = {}
    for path, action in iter_cli_actions(build_parser()):
        if option in action.option_strings and action.choices is not None:
            found[" ".join(path) or "<root>"] = {str(c) for c in action.choices}
    return found


def mcp_tools() -> Iterable:
    from memdiver.mcp_server.server import create_server

    return create_server()._tool_manager.list_tools()
