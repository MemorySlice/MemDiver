"""Share synthetic inputs and parsers for generated plugin and YARA tests.

Build a hit with the production neighborhood size. Normalize the
generated timestamp when comparing artifact contents. Parse the
requirement declarations from the plugin's syntax tree so each
assertion checks the intended requirement.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Dict, List, Tuple

import numpy as np

from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD


def strip_timestamp(text: str) -> str:
    """Normalize the embedded timestamp so tests can compare emitted plugin text."""
    return re.sub(r"Generated: \S+", "Generated: X", text)


def embedded_recipe(plugin_source: str) -> dict:
    """Read and decode the generated plugin's RECIPE_JSON assignment from its syntax tree."""
    for node in ast.parse(plugin_source).body:
        if not isinstance(node, ast.Assign):
            continue
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if "RECIPE_JSON" in targets and isinstance(node.value, ast.Constant):
            return json.loads(node.value.value)
    raise AssertionError("generated plugin has no RECIPE_JSON string assignment")


def synth_hit(
    ref_size: int = 1024,
    key_offset: int = 256,
    key_length: int = 32,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
) -> Tuple[bytes, Dict[str, object], int]:
    """Build a synthetic hit with lower-variance bytes on each side.

    Use the requested padding, clamped at the start of the reference.
    Return the reference bytes, hit fields, and neighbourhood length.
    """
    np.random.seed(3)
    ref = bytearray(np.random.randint(0, 256, ref_size, dtype=np.uint8).tobytes())
    nb_start = max(0, key_offset - neighborhood_pad)
    # The real slicer clamps at 0 / len(state); mirror the leading clamp so a
    # pad wider than ``key_offset`` still describes a self-consistent window.
    lead = key_offset - nb_start
    nb_variance: List[float] = (
        [100.0] * lead              # static struct preamble
        + [15000.0] * key_length    # volatile key region
        + [50.0] * neighborhood_pad  # static struct trailer
    )
    nb_len = len(nb_variance)
    hit: Dict[str, object] = {
        "offset": key_offset,
        "length": key_length,
        "neighborhood_start": nb_start,
        "neighborhood_variance": nb_variance,
    }
    return bytes(ref), hit, nb_len


def _requirement_kind(call: ast.Call) -> str:
    """Return the constructor name without its Requirement suffix."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return name[: -len("Requirement")] if name.endswith("Requirement") else name


def _keyword_value(node: ast.expr) -> object:
    """Literal value of a keyword argument, or its source text when not literal."""
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError):
        return ast.unparse(node)


def emitted_requirements(source: str) -> Dict[str, Dict[str, object]]:
    """Read the declarations in a generated plugin's ``get_requirements``.

    Return a mapping keyed by requirement name in declaration order.
    Each entry has ``kind``, ``optional``, ``default``, and ``has_default``.
    ``has_default`` distinguishes a missing default from an explicit
    ``default=None``. Parse each call so fields belong to the correct
    requirement even when another requirement has the same field value.
    """
    tree = ast.parse(source)
    requirements: Dict[str, Dict[str, object]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != "get_requirements":
            continue
        for call in ast.walk(node):
            if not isinstance(call, ast.Call):
                continue
            keywords = {
                kw.arg: kw.value for kw in call.keywords if kw.arg is not None
            }
            if "name" not in keywords:
                continue
            name = _keyword_value(keywords["name"])
            entry: Dict[str, object] = {"kind": _requirement_kind(call)}
            entry["optional"] = (
                _keyword_value(keywords["optional"]) if "optional" in keywords else None
            )
            entry["has_default"] = "default" in keywords
            entry["default"] = (
                _keyword_value(keywords["default"]) if "default" in keywords else None
            )
            requirements[str(name)] = entry
    return requirements
