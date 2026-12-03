"""Compare current CLI, HTTP, and MCP interfaces with their snapshots.

The CLI snapshot records argparse commands and options. OpenAPI
records routes, parameters, and schema fields. MCP records tool
names and parameter schemas. OpenAPI omits the release version,
and MCP omits descriptions.

After an intentional interface change, regenerate the snapshots::

    MEMDIVER_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_surface_snapshot.py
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
    required = action.required
    # argparse versions disagree on the flag for zero-or-more positionals.
    if not action.option_strings and action.nargs in (
        argparse.ZERO_OR_MORE, argparse.REMAINDER
    ):
        required = False
    return _dump({
        "options": list(action.option_strings),
        "dest": action.dest,
        "choices": None if action.choices is None else [str(c) for c in action.choices],
        "default": None if action.default is argparse.SUPPRESS else action.default,
        "nargs": action.nargs,
        "required": bool(required),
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
    """Keep structural fields while normalizing redundant upload metadata."""
    if isinstance(schema, dict):
        brief = {k: _schema_brief(v) for k, v in schema.items()
                 if k not in ("title", "description", "examples", "example")}
        # FastAPI versions differ in whether raw uploads also carry format: binary.
        if (brief.get("type") == "string"
                and brief.get("contentMediaType") == "application/octet-stream"
                and brief.get("format") == "binary"):
            del brief["format"]
        return brief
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
