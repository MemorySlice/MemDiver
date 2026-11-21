"""Interface snapshots (S0): freeze the CLI, HTTP and MCP surfaces.

A refactor that is meant to be behaviour-neutral must leave these three files
byte-identical; an intended interface change shows up as a reviewable diff.

* ``cli.snapshot.txt``     every argparse command / option: option strings, dest,
  choices, default, nargs, required, type, metavar, help, command help.
* ``openapi.snapshot.txt`` every HTTP path + method: operation id, parameters
  (name, location, required, schema), request/response schema refs, plus every
  component schema's property names / required / types (``info.version`` is
  omitted so a release bump is not an interface change).
* ``mcp.snapshot.txt``     every MCP tool: name and parameter schema (names,
  types, enums, defaults, required). Descriptions are deliberately NOT frozen
  (prose edits are covered by the vocabulary parity tests).

The files are ``*.snapshot.txt`` because ``.gitignore`` blanket-ignores
``*.json``: a JSON snapshot would silently never be committed.

Regenerate after an INTENDED interface change (then review the diff)::

    MEMDIVER_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_surface_snapshot.py

(the plugin template is intentionally not part of any snapshot).
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
from typing import Any, Callable, List

import pytest

from tests._drift_guard import UPDATE_SNAPSHOTS_ENV, iter_cli_actions

SNAPSHOT_DIR = Path(__file__).resolve().parent / "fixtures" / "surface_snapshot"
REGENERATE = f"{UPDATE_SNAPSHOTS_ENV}=1 python -m pytest tests/test_surface_snapshot.py"


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=repr)


# -- CLI --------------------------------------------------------------------------------


def _action_line(action: argparse.Action) -> str:
    return _dump({
        "options": list(action.option_strings),
        "dest": action.dest,
        "choices": None if action.choices is None else [str(c) for c in action.choices],
        "default": None if action.default is argparse.SUPPRESS else action.default,
        "nargs": action.nargs,
        "required": bool(getattr(action, "required", False)),
        "type": getattr(action.type, "__name__", None) if action.type else None,
        "metavar": action.metavar,
        "action": type(action).__name__,
        "help": action.help,
    })


def _subparser_help(parser: argparse.ArgumentParser) -> dict:
    out = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {a.dest: a.help for a in action._choices_actions}
            for name in action.choices:
                out[name] = helps.get(name)
    return out


def render_cli() -> str:
    from memdiver.cli.main import build_parser

    parser = build_parser()
    lines: List[str] = []

    def walk(p: argparse.ArgumentParser, path: tuple) -> None:
        lines.append(f"## {' '.join(path) or '<root>'}")
        lines.append(f"description: {_dump(p.description)}")
        for name, text in _subparser_help(p).items():
            lines.append(f"subcommand {name}: {_dump(text)}")
        for action in p._actions:
            if isinstance(action, argparse._SubParsersAction):
                continue
            lines.append(_action_line(action))
        for action in p._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, sub in action.choices.items():
                    walk(sub, path + (name,))

    walk(parser, ())
    return "\n".join(lines) + "\n"


# -- OpenAPI ----------------------------------------------------------------------------


def _schema_brief(schema: Any) -> Any:
    """A schema without prose (title / description / examples)."""
    if isinstance(schema, dict):
        return {k: _schema_brief(v) for k, v in schema.items()
                if k not in ("title", "description", "examples", "example")}
    if isinstance(schema, list):
        return [_schema_brief(v) for v in schema]
    return schema


def render_openapi() -> str:
    from memdiver.api.main import create_app

    spec = create_app().openapi()
    lines: List[str] = []
    for path in sorted(spec["paths"]):
        for method in sorted(spec["paths"][path]):
            op = spec["paths"][path][method]
            lines.append(f"## {method.upper()} {path}")
            lines.append(f"operationId: {op.get('operationId')}")
            for param in sorted(op.get("parameters", []),
                                key=lambda p: (p.get("in", ""), p.get("name", ""))):
                lines.append("param " + _dump({
                    "name": param.get("name"), "in": param.get("in"),
                    "required": param.get("required", False),
                    "schema": _schema_brief(param.get("schema"))}))
            body = op.get("requestBody")
            if body:
                lines.append("body " + _dump(_schema_brief(body.get("content"))))
            for code in sorted(op.get("responses", {})):
                content = op["responses"][code].get("content")
                lines.append(f"response {code} " + _dump(_schema_brief(content)))
    for name in sorted(spec.get("components", {}).get("schemas", {})):
        schema = spec["components"]["schemas"][name]
        lines.append(f"## schema {name}")
        lines.append("required: " + _dump(sorted(schema.get("required", []))))
        if "enum" in schema:
            lines.append("enum: " + _dump(schema["enum"]))
        for prop in sorted(schema.get("properties", {})):
            lines.append(f"prop {prop}: " + _dump(_schema_brief(schema["properties"][prop])))
    return "\n".join(lines) + "\n"


# -- MCP --------------------------------------------------------------------------------


def render_mcp() -> str:
    pytest.importorskip("mcp")
    from tests._drift_guard import mcp_tools

    lines: List[str] = []
    for tool in sorted(mcp_tools(), key=lambda t: t.name):
        lines.append(f"## {tool.name}")
        lines.append(_dump(_schema_brief(tool.parameters or {})))
    return "\n".join(lines) + "\n"


# -- harness ------------------------------------------------------------------------------


def _check(name: str, render: Callable[[], str]) -> None:
    path = SNAPSHOT_DIR / f"{name}.snapshot.txt"
    actual = render()
    if os.environ.get(UPDATE_SNAPSHOTS_ENV) == "1":
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8")
        return
    assert path.exists(), f"missing snapshot {path}; create it with: {REGENERATE}"
    expected = path.read_text(encoding="utf-8")
    if actual != expected:
        diff = "".join(list(difflib.unified_diff(
            expected.splitlines(keepends=True), actual.splitlines(keepends=True),
            "snapshot", "actual", n=1))[:80])
        pytest.fail(
            f"the {name} interface changed. If INTENDED, review this diff then run:\n"
            f"  {REGENERATE}\n\n{diff}")


def test_cli_surface_snapshot():
    _check("cli", render_cli)


def test_openapi_surface_snapshot():
    _check("openapi", render_openapi)


def test_mcp_surface_snapshot():
    _check("mcp", render_mcp)


def test_snapshot_renderers_are_deterministic():
    assert render_cli() == render_cli()
    assert render_openapi() == render_openapi()


def test_cli_snapshot_walks_the_whole_tree():
    from memdiver.cli.main import build_parser

    count = sum(1 for _ in iter_cli_actions(build_parser()))
    assert count > 500, "the CLI walk found suspiciously few actions"
