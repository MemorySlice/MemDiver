#!/usr/bin/env python3
"""Keep markdown line-number links into Python test files from drifting.

A tracked link points at a ``.py`` file with a ``#L<n>`` anchor and carries the
name of a function defined in that file as its double-quoted link title::

    [check: TShark MAC (C-SSH8)](../tests/test_x.py#L6704 "test_C_SSH8_...")
    [label](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_x.py#L1 "test_name")

The title is the stable key: the correct line is the ``def <title>(`` line
(the def itself, not its decorators). Relative targets resolve from the
markdown file's directory; GitHub ``blob/main`` URLs resolve from the repo
root. A ``#L<n>`` link into ``tests/*.py`` without a title is a problem too,
so untitled links cannot creep back in.

Usage:
    python scripts/check_doc_test_links.py --check            # report, exit 1 on problems
    python scripts/check_doc_test_links.py --fix              # rewrite stale #L numbers
    python scripts/check_doc_test_links.py --check a.md b.md  # explicit files

Stdlib only.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FILES = (
    REPO_ROOT / "vol3plugins" / "VALIDATION.md",
    REPO_ROOT / "docs" / "vol3" / "VALIDATION.md",
)
GITHUB_BLOB_PREFIX = "https://github.com/MemorySlice/MemDiver/blob/main/"

# ](target.py#L123 "title")  -- the title group is optional.
_LINK = re.compile(
    r'\]\((?P<target>[^)\s#]+\.py)#L(?P<line>\d+)(?:\s+"(?P<title>[^"]*)")?\)'
)


@dataclass(frozen=True)
class DocLink:
    """One ``#L<n>`` link into a Python file found in a markdown page."""

    md_path: Path
    md_line: int
    target: str
    line: int
    title: str | None
    span: tuple[int, int]  # span of the line digits inside the md text

    @property
    def location(self) -> str:
        return f"{_display(self.md_path)}:{self.md_line}"


@dataclass(frozen=True)
class Resolution:
    """Outcome of resolving one link: the correct line, or an error."""

    link: DocLink
    expected_line: int | None = None
    error: str | None = None

    @property
    def is_stale(self) -> bool:
        return self.error is None and self.expected_line != self.link.line


# ---------------------------------------------------------------- discovery


def _display(path: Path) -> str:
    """Path relative to the repo root when possible."""
    try:
        return str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def find_links(md_path: Path, text: str) -> list[DocLink]:
    """Every ``#L<n>`` link into a ``.py`` file in *text*."""
    links = []
    for match in _LINK.finditer(text):
        links.append(DocLink(
            md_path=md_path,
            md_line=text.count("\n", 0, match.start()) + 1,
            target=match.group("target"),
            line=int(match.group("line")),
            title=match.group("title"),
            span=match.span("line"),
        ))
    return links


def resolve_target(md_path: Path, target: str, repo_root: Path = REPO_ROOT) -> Path:
    """Map a link target (relative path or GitHub blob URL) to a local file."""
    if target.startswith(GITHUB_BLOB_PREFIX):
        return repo_root / target[len(GITHUB_BLOB_PREFIX):]
    return (md_path.parent / target).resolve()


def is_test_file(target: str) -> bool:
    """True when the target is a ``tests/*.py`` file."""
    return re.search(r"(^|/)tests/[^/]+\.py$", target) is not None


# --------------------------------------------------------------- resolution


def def_lines(source: str, name: str) -> list[int]:
    """1-based line numbers of every ``def name(`` / ``async def name(``."""
    pattern = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(name)}\s*\(")
    return [i for i, line in enumerate(source.splitlines(), 1) if pattern.match(line)]


def resolve_link(link: DocLink, repo_root: Path = REPO_ROOT) -> Resolution:
    """Find the def line for a titled link, or describe why it cannot."""
    if not link.title:
        return Resolution(link, error="untitled #L link into a test file")
    py_path = resolve_target(link.md_path, link.target, repo_root)
    if not py_path.is_file():
        return Resolution(link, error=f"file not found: {link.target}")
    lines = def_lines(py_path.read_text(encoding="utf-8"), link.title)
    if not lines:
        return Resolution(link, error=f"function {link.title!r} not found in {link.target}")
    if len(lines) > 1:
        return Resolution(link, error=f"function {link.title!r} defined {len(lines)} times"
                                      f" in {link.target} (lines {lines})")
    return Resolution(link, expected_line=lines[0])


def tracked_links(md_path: Path, text: str) -> list[DocLink]:
    """Links that must be checked: titled ones, plus untitled test-file links."""
    return [link for link in find_links(md_path, text)
            if link.title or is_test_file(link.target)]


def resolve_file(md_path: Path, repo_root: Path = REPO_ROOT) -> list[Resolution]:
    """Resolve every tracked link in one markdown file."""
    text = md_path.read_text(encoding="utf-8")
    return [resolve_link(link, repo_root) for link in tracked_links(md_path, text)]


# --------------------------------------------------------------------- fix


def apply_fixes(text: str, resolutions: list[Resolution]) -> str:
    """Rewrite the ``#L`` number of every stale link (right to left)."""
    stale = sorted((r for r in resolutions if r.is_stale),
                   key=lambda r: r.link.span[0], reverse=True)
    for resolution in stale:
        start, end = resolution.link.span
        text = text[:start] + str(resolution.expected_line) + text[end:]
    return text


def fix_file(md_path: Path, resolutions: list[Resolution]) -> None:
    """Write the fixed markdown back in place when anything is stale."""
    if any(r.is_stale for r in resolutions):
        text = md_path.read_text(encoding="utf-8")
        md_path.write_text(apply_fixes(text, resolutions), encoding="utf-8")


# ------------------------------------------------------------------- report


def describe(resolution: Resolution) -> str:
    """One human-readable line for a stale or broken link."""
    link = resolution.link
    if resolution.error:
        return f"{link.location}: {resolution.error} (#L{link.line})"
    return (f"{link.location}: {link.title!r} has #L{link.line},"
            f" should be #L{resolution.expected_line}")


def run(md_paths: list[Path], fix: bool, repo_root: Path = REPO_ROOT) -> int:
    """Check (and optionally fix) *md_paths*; return the process exit code."""
    all_resolutions: list[Resolution] = []
    for md_path in md_paths:
        resolutions = resolve_file(md_path, repo_root)
        if fix:
            fix_file(md_path, resolutions)
        all_resolutions.extend(resolutions)
    broken = [r for r in all_resolutions if r.error]
    stale = [r for r in all_resolutions if r.is_stale]
    for resolution in broken + stale:
        prefix = "fixed: " if fix and resolution.is_stale else ""
        print(prefix + describe(resolution))
    remaining = len(broken) + (0 if fix else len(stale))
    print(f"{len(all_resolutions)} link(s), {remaining} problem(s)")
    return 1 if remaining else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report stale/broken links")
    mode.add_argument("--fix", action="store_true", help="rewrite stale #L numbers in place")
    parser.add_argument("files", nargs="*", type=Path,
                        help="markdown files (default: the two VALIDATION.md pages)")
    args = parser.parse_args(argv)
    md_paths = args.files or list(DEFAULT_FILES)
    missing = [p for p in md_paths if not p.is_file()]
    if missing:
        for path in missing:
            print(f"markdown file not found: {path}", file=sys.stderr)
        return 1
    return run(md_paths, fix=args.fix)


if __name__ == "__main__":
    sys.exit(main())
