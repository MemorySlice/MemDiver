"""Tests for scripts/check_doc_test_links.py (markdown #L links into tests)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_doc_test_links.py"
_SPEC = importlib.util.spec_from_file_location("check_doc_test_links", _SCRIPT)
checker = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = checker  # dataclasses look the module up by name
_SPEC.loader.exec_module(checker)

GITHUB = checker.GITHUB_BLOB_PREFIX

TEST_SOURCE = '''\
import pytest


def helper():
    pass


@pytest.mark.slow
def test_alpha():
    pass


async def test_beta():
    pass
'''
ALPHA_LINE = 9   # the def line, not the decorator on line 8
BETA_LINE = 13


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Fake repo: tests/test_fake.py and an empty docs/ directory."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_fake.py").write_text(TEST_SOURCE)
    (tmp_path / "docs").mkdir()
    return tmp_path


def write_md(repo: Path, body: str) -> Path:
    md = repo / "docs" / "page.md"
    md.write_text(body)
    return md


def rel_link(line: int, title: str | None = "test_alpha") -> str:
    suffix = f' "{title}"' if title is not None else ""
    return f"[check: alpha (C-X1)](../tests/test_fake.py#L{line}{suffix})"


def test_def_lines_skips_decorators_and_finds_async():
    assert checker.def_lines(TEST_SOURCE, "test_alpha") == [ALPHA_LINE]
    assert checker.def_lines(TEST_SOURCE, "test_beta") == [BETA_LINE]
    assert checker.def_lines(TEST_SOURCE, "test_al") == []


def test_up_to_date_link_passes(repo, capsys):
    md = write_md(repo, f"See {rel_link(ALPHA_LINE)}.\n")
    assert checker.run([md], fix=False, repo_root=repo) == 0
    assert "1 link(s), 0 problem(s)" in capsys.readouterr().out


def test_stale_link_detected(repo, capsys):
    md = write_md(repo, f"intro\n{rel_link(3)}\n")
    assert checker.run([md], fix=False, repo_root=repo) == 1
    out = capsys.readouterr().out
    assert "page.md:2" in out
    assert f"has #L3, should be #L{ALPHA_LINE}" in out
    assert "#L3" in md.read_text()  # --check never writes


def test_stale_link_fixed(repo):
    md = write_md(repo, f"{rel_link(3)} and {rel_link(99, 'test_beta')}\n")
    assert checker.run([md], fix=True, repo_root=repo) == 0
    assert md.read_text() == f"{rel_link(ALPHA_LINE)} and {rel_link(BETA_LINE, 'test_beta')}\n"
    assert checker.run([md], fix=False, repo_root=repo) == 0


def test_missing_function_reported(repo, capsys):
    md = write_md(repo, rel_link(1, "test_gone") + "\n")
    assert checker.run([md], fix=True, repo_root=repo) == 1
    assert "'test_gone' not found" in capsys.readouterr().out


def test_missing_file_reported(repo, capsys):
    md = write_md(repo, '[x](../tests/test_nope.py#L1 "test_alpha")\n')
    assert checker.run([md], fix=False, repo_root=repo) == 1
    assert "file not found" in capsys.readouterr().out


def test_duplicate_function_reported(repo, capsys):
    (repo / "tests" / "test_fake.py").write_text(TEST_SOURCE + "\n\ndef test_alpha():\n    pass\n")
    md = write_md(repo, rel_link(ALPHA_LINE) + "\n")
    assert checker.run([md], fix=False, repo_root=repo) == 1
    assert "defined 2 times" in capsys.readouterr().out


def test_untitled_test_link_reported(repo, capsys):
    md = write_md(repo, rel_link(ALPHA_LINE, title=None) + "\n")
    assert checker.run([md], fix=False, repo_root=repo) == 1
    assert "untitled" in capsys.readouterr().out


def test_untitled_link_outside_tests_ignored(repo, capsys):
    (repo / "src.py").write_text("def f():\n    pass\n")
    md = write_md(repo, "[src](../src.py#L1)\n")
    assert checker.run([md], fix=False, repo_root=repo) == 0
    assert "0 link(s), 0 problem(s)" in capsys.readouterr().out


def test_github_and_relative_forms_both_resolve(repo):
    github = f'[gh (C-X2)]({GITHUB}tests/test_fake.py#L1 "test_beta")'
    md = write_md(repo, f"{rel_link(1)}\n{github}\n")
    resolutions = checker.resolve_file(md, repo_root=repo)
    assert [r.expected_line for r in resolutions] == [ALPHA_LINE, BETA_LINE]
    assert all(r.error is None for r in resolutions)
    checker.run([md], fix=True, repo_root=repo)
    assert f"test_fake.py#L{BETA_LINE} " in md.read_text()


def test_main_rejects_missing_markdown(tmp_path):
    assert checker.main(["--check", str(tmp_path / "absent.md")]) == 1
