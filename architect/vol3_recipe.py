"""Recipe v2: a declarative description of a synthesized Volatility 3 plugin.

A :class:`PluginRecipe` specifies how to locate and extract a candidate
(``locators`` and ``decoder``), how to check it
(``oracle``: a format oracle from :mod:`memdiver.oracles` plus its evidence
sample) and what to export. :func:`render` turns a recipe into the source of a
standalone single-file plugin (template ``templates/vol3_plugin_v2.py.tmpl``)
that imports only the standard library and ``volatility3`` and carries the
oracle source inlined verbatim by :mod:`memdiver.oracles.embed`.
:func:`emit` writes the plugin plus its ``.recipe.json`` (and ``.yar`` when
there is an anchor) and self-tests it in-process with
:func:`memdiver.engine.vol3_verify.run_over_buffer`.

:func:`recipe_from_located_key` builds a recipe from real data: it locates a
known key in one or more captures (``engine.key_location``), wildcards the key
bytes, measures the static mask of the neighbourhood across every occurrence
(``StaticChecker``) and packs the oracle sample with the format module.

Design rule: the ANCHOR only proposes candidates; the ORACLE alone decides
``Proven``. A weak anchor therefore costs time (extra, capped candidates),
never a false proof. Degenerate anchors (filler such as zero padding) are
still refused by :func:`emit` unless ``strict_anchors=False``.

Adjacent-secret rule: a static anchor byte is copied verbatim into the plugin,
so a HIGH-ENTROPY static run (>= 16 bytes, >= 3.5 bits/byte over 16 bytes)
next to the key may be another secret of the same session (an IV, a second
key). :func:`recipe_from_located_key` therefore refuses such an anchor unless
``allow_high_entropy_context=True`` -- EXCEPT when the mask was measured over
captures holding at least two different keys. A run that stays identical
across those captures is treated as a constant for this check. Inspect its
provenance before treating it as safe to distribute.

Key-derived rule (unconditional, no flag lifts it): any static run of >= 8
bytes equal to material derived from a located key -- its AES-128/192/256
schedules (both word orders), its XTS halves and their schedules,
``sha256(key)`` (the dm-crypt ESSIV salt) and its schedules -- is wildcarded
(:func:`key_derived_material`): those bytes ARE the key in another form, and
with a single training window they would otherwise be copied into the plugin.
The provenance never records ``sha256(key)`` either (it is the ESSIV key of
``cbc-essiv:sha256``); it records a domain-separated :func:`key_id`.

:func:`recipe_from_pointer_paths` builds a recipe whose first locator is a
``pointer_path``: the pointer chains from a module global to the key that are
identical in every source (``engine.pointer_paths``), each under a label (the
key's role when the caller names it, else ``path#k``). It needs process
memory with a VMA listing (``.mdview`` views, image-extracted ``.msl``) and
is what a synthesis uses when no anchor survives across sibling sessions.

Layering: ``architect`` imports ``engine``/``core``/``oracles`` only inside
functions (``engine.vol3_emit`` imports ``architect`` at module level).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from os import path as os_path
from os import stat as os_stat
from os import walk as os_walk
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .pattern_generator import PatternGenerator

logger = logging.getLogger("memdiver.architect.vol3_recipe")

SCHEMA_ID = "memdiver-vol3-recipe/2"
TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "vol3_plugin_v2.py.tmpl"
#: Inlined (with ``engine.thread_frames``' runtime block) only for recipes with a thread path.
REPORT_TEMPLATE_PATH = TEMPLATE_PATH.parent / "vol3_report.py.tmpl"
THREAD_TEMPLATE_PATH = TEMPLATE_PATH.parent / "vol3_thread_roots.py.tmpl"
#: Inlined only for recipes with a pointer path (the Windows ``--pid`` / ``--comm`` adapter).
WINDOWS_TEMPLATE_PATH = TEMPLATE_PATH.parent / "vol3_windows_scope.py.tmpl"
#: The compact Windows x64 adapter of a recipe learned on Windows sources (its thread part
#: only with a thread path); see :func:`windows_scope_flavour`.
WINDOWS_PROCESS_TEMPLATE_PATH = TEMPLATE_PATH.parent / "vol3_windows_process.py.tmpl"
WINDOWS_THREADS_TEMPLATE_PATH = TEMPLATE_PATH.parent / "vol3_windows_threads.py.tmpl"

# IMPLEMENTED_LOCATORS / RESERVED_LOCATORS are derived from LOCATOR_SPECS (below the
# validators it names); POINTER_PATH_ROOTS from POINTER_PATH_ROOT_CHECKS.
CANDIDATE_LAYOUTS = ("single",)
SAMPLE_INLINE_MAX = 8 * 1024

#: Degenerate-anchor thresholds, the values ``export_key_pattern`` uses
#: (``app.tools_pipeline.KEY_PATTERN_MIN_ANCHOR_BYTES`` / ``..._BITS``): fewer
#: than 3 distinct anchor byte values, or zero bits/byte, is filler.
MIN_ANCHOR_DISTINCT_BYTES = 3
MIN_ANCHOR_SHANNON_BITS = 0.0

DEFAULT_CONTEXT = 64
#: The entropy locator's threshold for a 32-byte key; other key lengths get
#: :func:`entropy_threshold_for` (a 16-byte window can never reach 4.5 bits/byte).
DEFAULT_ENTROPY_THRESHOLD = 4.5
DEFAULT_MAX_ANCHOR_HITS = 4096
DEFAULT_MAX_ENTROPY_CANDIDATES = 500_000
#: Largest entropy-scan step inferred from observed key alignment.
MAX_INFERRED_STEP = 8
#: Adjacent-secret guard: a static run of at least this many bytes with a
#: window of that size at or above HIGH_ENTROPY_BITS bits/byte is "high entropy".
HIGH_ENTROPY_RUN = 16
HIGH_ENTROPY_BITS = 3.5
#: Key-derived guard: a run this long equal to material derived from the
#: located key (AES schedule, sha256) is wildcarded, whatever the flags.
KEY_DERIVED_RUN = 8
#: Domain separation for the provenance key fingerprint: a bare sha256(key)
#: IS a secret for dm-crypt aes-cbc-essiv:sha256 (the ESSIV cipher key).
KEY_ID_PREFIX = b"memdiver-vol3-recipe/key-id\x00"
SAMPLE_DIR_MAX_DEPTH = 3
SAMPLE_DIR_MAX_FILES = 10000
_TOKEN = re.compile(r"^(?:[0-9a-fA-F]{2}|\?\?)$")


class RecipeError(ValueError):
    """A recipe is malformed or cannot be rendered."""


class UnimplementedLocatorError(NotImplementedError):
    """A recognised, reserved locator kind that no template implements yet."""


class DegenerateAnchorError(RecipeError):
    """An anchor's static bytes are filler and would match almost anywhere."""


class HighEntropyContextError(RecipeError):
    """A static anchor run looks like a neighbouring secret (see the module docstring)."""


class NoPointerPathError(RecipeError):
    """No pointer path to the key is identical in every source."""


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Locator:
    """How candidates are found: ``kind`` plus its JSON-able ``params``."""

    kind: str
    params: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in LOCATOR_SPECS:
            raise RecipeError(f"unknown locator kind {self.kind!r}; known: "
                              f"{IMPLEMENTED_LOCATORS + RESERVED_LOCATORS}")
        object.__setattr__(self, "params", dict(self.params))

    @property
    def implemented(self) -> bool:
        return LOCATOR_SPECS[self.kind].implemented

    def to_dict(self) -> dict:
        return {"kind": self.kind, "params": dict(self.params)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Locator":
        return cls(str(data["kind"]), dict(data.get("params") or {}))


@dataclass(frozen=True)
class Decoder:
    """Cuts a candidate key out of a located window."""

    key_offset: int
    key_length: int
    candidate_layout: str = "single"
    cipher: Optional[str] = None
    fields: Tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.key_length <= 0 or self.key_offset < 0:
            raise RecipeError("decoder needs key_offset >= 0 and key_length > 0")
        if self.candidate_layout not in CANDIDATE_LAYOUTS:
            raise RecipeError(f"candidate_layout {self.candidate_layout!r} is not "
                              f"implemented; known: {CANDIDATE_LAYOUTS}")
        object.__setattr__(self, "fields", tuple(dict(f) for f in self.fields))

    def to_dict(self) -> dict:
        return {"key_offset": self.key_offset, "key_length": self.key_length,
                "candidate_layout": self.candidate_layout, "cipher": self.cipher,
                "fields": [dict(f) for f in self.fields]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Decoder":
        return cls(int(data["key_offset"]), int(data["key_length"]),
                   str(data.get("candidate_layout") or "single"), data.get("cipher"),
                   tuple(data.get("fields") or ()))


@dataclass(frozen=True)
class OracleSample:
    """Store oracle evidence as inline Base64 up to 8 KiB or as a file path."""

    inline_b64: Optional[str] = None
    path: Optional[str] = None
    sha256: Optional[str] = None

    def __post_init__(self) -> None:
        if (self.inline_b64 is None) == (self.path is None):
            raise RecipeError("an oracle sample is inline_b64 XOR path")
        if self.inline_b64 is not None:
            blob = base64.b64decode(self.inline_b64, validate=True)
            if len(blob) > SAMPLE_INLINE_MAX:
                raise RecipeError(f"inline sample is {len(blob)} bytes "
                                  f"(cap {SAMPLE_INLINE_MAX})")
            digest = hashlib.sha256(blob).hexdigest()
            if self.sha256 is None:
                object.__setattr__(self, "sha256", digest)
            elif self.sha256 != digest:
                raise RecipeError("inline sample does not match its sha256")

    @classmethod
    def from_bytes(cls, blob: bytes) -> "OracleSample":
        return cls(inline_b64=base64.b64encode(bytes(blob)).decode("ascii"))

    def blob(self) -> bytes:
        """Read the sample bytes and verify the SHA-256 digest when available."""
        data = (base64.b64decode(self.inline_b64) if self.inline_b64 is not None
                else Path(str(self.path)).read_bytes())
        if self.sha256 and hashlib.sha256(data).hexdigest() != self.sha256:
            raise RecipeError("oracle sample does not match its sha256")
        return data

    def to_dict(self) -> dict:
        return {"inline_b64": self.inline_b64, "path": self.path, "sha256": self.sha256}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OracleSample":
        return cls(data.get("inline_b64"), data.get("path"), data.get("sha256"))


#: ctx keys the generated plugin fills at run time; a recipe's static ctx may not set them.
RUNTIME_ORACLE_CTX_KEYS = ("found", "layer", "read", "find", "offset", "locators")


@dataclass(frozen=True)
class OracleSpec:
    """Which format oracle proves candidates, its params, its sample and its static ctx.

    ``ctx`` (JSON values only, default empty) is merged UNDER the ctx the plugin
    builds at run time (:data:`RUNTIME_ORACLE_CTX_KEYS`) for every ``verify``.
    """

    kind: str
    params: Mapping[str, Any] = field(default_factory=dict)
    sample: Optional[OracleSample] = None
    ctx: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "params", dict(self.params))
        object.__setattr__(self, "ctx", _checked_oracle_ctx(self.ctx))

    def to_dict(self) -> dict:
        data = {"kind": self.kind, "params": dict(self.params),
                "sample": self.sample.to_dict() if self.sample else None}
        if self.ctx:  # omitted when empty: recipes without a ctx stay byte-identical
            data["ctx"] = dict(self.ctx)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OracleSpec":
        sample = data.get("sample")
        return cls(str(data["kind"]), dict(data.get("params") or {}),
                   OracleSample.from_dict(sample) if sample else None,
                   dict(data.get("ctx") or {}))


def _checked_oracle_ctx(ctx: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """A static oracle ctx: a JSON-serialisable dict without run-time keys."""
    ctx = dict(ctx or {})
    reserved = sorted(set(ctx) & set(RUNTIME_ORACLE_CTX_KEYS))
    if reserved:
        raise RecipeError(f"oracle ctx keys {reserved} are filled by the plugin at run time")
    try:
        json.dumps(ctx, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise RecipeError(f"oracle ctx must be JSON-serialisable: {exc}") from exc
    return ctx


@dataclass(frozen=True)
class Exporter:
    """Report formats the plugin can write with ``--export``."""

    formats: Tuple[str, ...] = ("json",)

    def __post_init__(self) -> None:
        unknown = [f for f in self.formats if f != "json"]
        if unknown:
            raise RecipeError(f"unsupported export formats {unknown}; known: ['json']")
        object.__setattr__(self, "formats", tuple(self.formats))

    def to_dict(self) -> dict:
        return {"formats": list(self.formats)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Exporter":
        return cls(tuple(data.get("formats") or ("json",)))


_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class PluginRecipe:
    """Everything needed to render one synthesized plugin."""

    name: str
    class_name: str
    description: str
    locators: Tuple[Locator, ...]
    decoder: Decoder
    oracle: Optional[OracleSpec] = None
    exporter: Exporter = field(default_factory=Exporter)
    provenance: Mapping[str, Any] = field(default_factory=dict)
    #: Per pointer-path label, the ordered oracles that may prove its candidates
    #: (a multi-key recipe, :mod:`architect.vol3_recipe_multikey`); a candidate is
    #: proven by the FIRST that proves it. Empty: ``oracle`` judges every candidate.
    label_oracles: Mapping[str, Tuple[OracleSpec, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for label, value in (("name", self.name), ("class_name", self.class_name)):
            if not _IDENT.match(value):
                raise RecipeError(f"{label} {value!r} is not a Python identifier")
        if not self.locators:
            raise RecipeError("a recipe needs at least one locator")
        object.__setattr__(self, "locators", tuple(self.locators))
        object.__setattr__(self, "provenance", dict(self.provenance))
        object.__setattr__(self, "label_oracles", _checked_label_oracles(self.label_oracles))

    def to_dict(self) -> dict:
        data = {"schema": SCHEMA_ID, "name": self.name, "class_name": self.class_name,
                "description": self.description,
                "locators": [loc.to_dict() for loc in self.locators],
                "decoder": self.decoder.to_dict(),
                "oracle": self.oracle.to_dict() if self.oracle else None,
                "exporter": self.exporter.to_dict(),
                "provenance": dict(self.provenance)}
        if self.label_oracles:  # omitted when empty: single-key recipes stay byte-identical
            data["label_oracles"] = {label: [spec.to_dict() for spec in chain]
                                     for label, chain in self.label_oracles.items()}
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=1, sort_keys=True)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PluginRecipe":
        if data.get("schema") != SCHEMA_ID:
            raise RecipeError(f"schema {data.get('schema')!r} is not {SCHEMA_ID!r}")
        oracle = data.get("oracle")
        return cls(
            name=str(data["name"]), class_name=str(data["class_name"]),
            description=str(data.get("description") or ""),
            locators=tuple(Locator.from_dict(loc) for loc in data["locators"]),
            decoder=Decoder.from_dict(data["decoder"]),
            oracle=OracleSpec.from_dict(oracle) if oracle else None,
            exporter=Exporter.from_dict(data.get("exporter") or {}),
            provenance=dict(data.get("provenance") or {}),
            label_oracles={str(label): tuple(OracleSpec.from_dict(s) for s in chain)
                           for label, chain in (data.get("label_oracles") or {}).items()},
        )

    @classmethod
    def from_json(cls, text: str) -> "PluginRecipe":
        return cls.from_dict(json.loads(text))

    def anchor_locators(self) -> List[Locator]:
        return [loc for loc in self.locators if LOCATOR_SPECS[loc.kind].anchor]

    def oracle_specs(self) -> List[OracleSpec]:
        """Every oracle spec of the plugin: the single-key one, then each label's chain."""
        return ([self.oracle] if self.oracle else []) + [
            spec for chain in self.label_oracles.values() for spec in chain]

    def oracle_kinds(self) -> List[str]:
        """Every oracle format the plugin inlines, once each, in first-use order."""
        return list(OrderedDict.fromkeys(spec.kind for spec in self.oracle_specs()))


#: A pointer-path label is shown in a row's Detail as ``path <a>,<b>; ...``.
_LABEL = re.compile(r"^[A-Za-z0-9_.:#-]{1,64}$")


def check_label(label: Any) -> str:
    """*label* when it can name a pointer path in a row's Detail, else RecipeError."""
    if not isinstance(label, str) or not _LABEL.match(label):
        raise RecipeError(f"label {label!r} must be 1-64 of A-Z a-z 0-9 _ . : # -")
    return label


def _checked_label_oracles(value: Optional[Mapping[str, Any]]
                           ) -> Dict[str, Tuple[OracleSpec, ...]]:
    """``{label: (OracleSpec, ...)}``: safe labels, each with >= 1 oracle."""
    checked: Dict[str, Tuple[OracleSpec, ...]] = {}
    for label, chain in dict(value or {}).items():
        specs = tuple(chain)
        if not specs or not all(isinstance(s, OracleSpec) for s in specs):
            raise RecipeError(f"label {label!r} needs a non-empty list of oracles")
        checked[check_label(label)] = specs
    return checked


# --------------------------------------------------------------------------
# Anchor quality
# --------------------------------------------------------------------------

def _anchor_parts(tokens: str) -> Tuple[bytes, List[bool]]:
    """``(reference bytes, static mask)`` of a wildcard token string."""
    values, mask = [], []
    for token in tokens.split():
        mask.append(token != "??")  # nosec B105 -- "??" is a YARA-style wildcard byte, not a password
        values.append(0 if token == "??" else int(token, 16))  # nosec B105 -- wildcard byte
    return bytes(values), mask


def anchor_quality(locator: Locator) -> Dict[str, Any]:
    """``PatternGenerator.anchor_distinctiveness`` of an anchor + a ``degenerate`` flag."""
    reference, mask = _anchor_parts(str(locator.params.get("pattern", "")))
    quality: Dict[str, Any] = dict(PatternGenerator.anchor_distinctiveness(reference, mask))
    quality["degenerate"] = bool(
        quality["distinct_bytes"] < MIN_ANCHOR_DISTINCT_BYTES
        or quality["shannon_bits"] <= MIN_ANCHOR_SHANNON_BITS)
    return quality


def check_anchors(recipe: PluginRecipe, strict: bool = True) -> List[Dict[str, Any]]:
    """Report degenerate anchors. In strict mode, raise on the first one."""
    diagnostics = []
    for index, locator in enumerate(recipe.anchor_locators()):
        quality = anchor_quality(locator)
        if not quality["degenerate"]:
            continue
        message = (f"anchor {index} is degenerate: {quality['distinct_bytes']} distinct "
                   f"byte value(s), {quality['shannon_bits']} bits/byte over "
                   f"{quality['static_bytes']} static bytes; it pins filler, not "
                   f"structure. Widen the context or add captures.")
        if strict:
            raise DegenerateAnchorError(message)
        diagnostics.append({"code": "vol3_recipe.degenerate_anchor", "severity": "warning",
                            "message": message, "details": quality})
    return diagnostics


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

_PLACEHOLDER = re.compile(r"@@([A-Z_]+)@@")
_NO_ORACLE_BUNDLE = "# (no oracle inlined)\nMEMDIVER_INLINED_SOURCES = ''\n"


def _check_renderable(recipe: PluginRecipe) -> None:
    for locator in recipe.locators:
        if not locator.implemented:
            raise UnimplementedLocatorError(
                f"locator kind {locator.kind!r} is reserved but not implemented by the "
                f"v2 template yet; implemented: {IMPLEMENTED_LOCATORS}")
    # Table order, kind by kind: every anchor is checked before any pointer path.
    for kind, spec in LOCATOR_SPECS.items():
        if spec.check is None:
            continue
        for locator in recipe.locators:
            if locator.kind == kind:
                spec.check(locator, recipe.decoder)


_POINTER_PATH_INT_FIELDS = ("root_offset", "final_offset")


def _thread_path_vocabulary() -> Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    """``(anchors, arches, threads)`` a ``root: thread`` path may name, from the engine that
    learns them (``engine.thread_paths`` / ``engine.thread_frames``, imported lazily)."""
    from memdiver.engine.thread_frames import THREAD_FP_ARCH
    from memdiver.engine.thread_paths import ANCHOR_FRAME, ANCHOR_SP, THREAD_ANY, THREAD_MAIN

    return ((ANCHOR_FRAME, ANCHOR_SP), tuple(sorted(set(THREAD_FP_ARCH.values()))),
            (THREAD_ANY, THREAD_MAIN))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_pointer_paths(locator: Locator) -> None:
    """A ``pointer_path`` locator holds >= 1 path, each checked by its root's entry in
    :data:`POINTER_PATH_ROOT_CHECKS` (an unknown root fails the module checks first,
    then names the known roots)."""
    paths = locator.params.get("paths")
    if not isinstance(paths, list) or not paths:
        raise RecipeError("pointer_path locator needs a non-empty 'paths' list")
    for index, path in enumerate(paths):
        root = path.get("root", "module") if isinstance(path, dict) else "module"
        check = POINTER_PATH_ROOT_CHECKS.get(root)
        if check is None:
            _check_module_path(index, path)
            raise RecipeError(f"pointer path {index}: root must be one of {POINTER_PATH_ROOTS}")
        check(index, path)


def _check_module_path(index: int, path: Any) -> None:
    """A module-rooted path: module, label, integer offsets, optional key length."""
    if not isinstance(path, dict) or not path.get("module") or not path.get("label"):
        raise RecipeError(f"pointer path {index} needs 'module' and 'label'")
    values = [path.get(k) for k in _POINTER_PATH_INT_FIELDS] + list(path.get("hops") or [])
    if not all(_is_int(v) for v in values):
        raise RecipeError(f"pointer path {index}: root_offset, hops and final_offset "
                          f"must be integers")
    if "key_length" in path and not (_is_int(path["key_length"]) and path["key_length"] > 0):
        raise RecipeError(f"pointer path {index}: key_length must be a positive integer")


def _check_value_path(index: int, path: Mapping[str, Any]) -> None:
    """A ``root: value`` path: a module path whose tag sits at an integer value_offset."""
    _check_module_path(index, path)
    if not _is_int(path.get("value_offset")):
        raise RecipeError(f"pointer path {index}: a value root needs an integer "
                          f"value_offset")


def _check_thread_path(index: int, path: Mapping[str, Any]) -> None:
    """A ``root: thread`` path: a label, an anchor, integer offsets (``root_offset`` 0: the
    slot itself is the root), an architecture; a ``frame`` anchor also names its module and
    a non-negative return offset."""
    anchors, arches, threads = _thread_path_vocabulary()
    where = f"pointer path {index} (thread root)"
    if not path.get("label"):
        raise RecipeError(f"{where} needs a 'label'")
    if path.get("anchor") not in anchors:
        raise RecipeError(f"{where}: anchor must be one of {anchors}")
    values = [path.get(k) for k in ("slot_offset", "root_offset", "final_offset")]
    if not all(_is_int(v) for v in values + list(path.get("hops") or [])):
        raise RecipeError(f"{where}: slot_offset, root_offset, hops and final_offset must "
                          f"be integers")
    if path["root_offset"] != 0:
        raise RecipeError(f"{where}: root_offset must be 0 (the stack slot is the root)")
    if path.get("anchor") == anchors[0] and not (
            isinstance(path.get("frame_module"), str) and path["frame_module"]
            and _is_int(path.get("frame_return")) and path["frame_return"] >= 0):
        raise RecipeError(f"{where}: a frame anchor needs 'frame_module' and a non-negative "
                          f"integer 'frame_return'")
    if path.get("arch") not in arches:
        raise RecipeError(f"{where}: arch must be one of {arches}")
    if path.get("thread", threads[0]) not in threads:
        raise RecipeError(f"{where}: thread must be one of {threads}")
    if "key_length" in path and not (_is_int(path["key_length"]) and path["key_length"] > 0):
        raise RecipeError(f"{where}: key_length must be a positive integer")


def _check_anchor_tokens(locator: Locator, decoder: Decoder) -> None:
    """An anchor pattern is hex byte tokens / ``??``, holds the key, has a static byte."""
    tokens = str(locator.params.get("pattern", "")).split()
    bad = [t for t in tokens if not _TOKEN.match(t)]
    if not tokens or bad:
        raise RecipeError(f"anchor pattern has invalid tokens {bad[:5]} (want 'aa' or '??')")
    if all(t == "??" for t in tokens):
        raise RecipeError("anchor pattern has no static byte")
    key_offset = int(locator.params.get("key_offset", decoder.key_offset))
    key_length = int(locator.params.get("key_length", decoder.key_length))
    if key_offset + key_length > len(tokens):
        raise RecipeError(f"key [{key_offset}, +{key_length}) lies outside the "
                          f"{len(tokens)}-byte anchor pattern")


# --------------------------------------------------------------------------
# Locator / pointer-root tables: the one place a kind is declared
# --------------------------------------------------------------------------

def _anchor_key_lengths(locator: Locator, default: int) -> Tuple[int, ...]:
    length = locator.params.get("key_length")
    return (int(length),) if length else ()


def _pointer_path_key_lengths(locator: Locator, default: int) -> Tuple[int, ...]:
    return tuple(int(path.get("key_length") or default)
                 for path in locator.params.get("paths") or ())


def _check_pointer_path_locator(locator: Locator, decoder: Decoder) -> None:
    _check_pointer_paths(locator)


#: ``scudo_block`` ``fallback`` values: where to scan when no mapping carries a Scudo name.
SCUDO_BLOCK_FALLBACKS = ("anonymous", "none")
#: Default ``max_blocks``: header matches kept per site and scan target before the
#: locator stops and reports ``truncated`` (never a silent cut).
SCUDO_BLOCK_MAX_BLOCKS = 1_000_000


def _scudo_sites(locator: Locator) -> List[Mapping[str, Any]]:
    sites = locator.params.get("sites")
    if not isinstance(sites, list) or not sites:
        raise RecipeError("scudo_block needs a non-empty list of sites")
    return sites


def _check_scudo_site(index: int, site: Any) -> None:
    from memdiver.heap.allocators.scudo_header import scudo_parse_signature

    where = f"scudo_block site {index}"
    if not isinstance(site, Mapping):
        raise RecipeError(f"{where} must be an object")
    try:
        parsed = scudo_parse_signature(site.get("signature", ""))
    except ValueError as exc:
        raise RecipeError(f"{where}: {exc}") from exc
    fields = (site.get("class_id"), site.get("origin"), site.get("size"))
    if not all(_is_int(v) for v in fields) or tuple(int(v) for v in fields) != parsed:
        raise RecipeError(f"{where}: class_id/origin/size {fields} do not match "
                          f"signature {site.get('signature')!r}")
    if not 1 <= parsed[0] <= 0xFF or not 0 <= parsed[1] <= 3 or not 0 < parsed[2] <= 0xFFFFF:
        raise RecipeError(f"{where}: class, origin or size out of the header's range")
    if site.get("state", 1) not in (0, 1, 2):
        raise RecipeError(f"{where}: state must be 0, 1 or 2")
    size = parsed[2]
    keys = site.get("keys")
    if not isinstance(keys, list) or not keys:
        raise RecipeError(f"{where} needs a non-empty list of keys")
    for key in keys:
        offset, length = key.get("offset"), key.get("length")
        if not (_is_int(offset) and _is_int(length) and offset >= 0 and length > 0):
            raise RecipeError(f"{where}: key offset/length must be integers >= 0 / > 0")
        if offset + length > size:
            raise RecipeError(f"{where}: key [{offset}, +{length}) lies outside the "
                              f"{size}-byte block")
        check_label(key.get("label"))
    mask = site.get("mask")
    if mask is not None:
        tokens = str(mask).split()
        bad = [t for t in tokens if not _TOKEN.match(t)]
        if bad or len(tokens) != size:
            raise RecipeError(f"{where}: mask must be {size} tokens 'aa' or '??' "
                              f"(got {len(tokens)}, invalid {bad[:5]})")
    proof = site.get("proof_mappings", [])
    if not isinstance(proof, list) or not all(isinstance(n, str) for n in proof):
        raise RecipeError(f"{where}: proof_mappings must be a list of mapping names")


def _check_scudo_block(locator: Locator, decoder: Decoder) -> None:
    """Sites with a consistent signature, keys inside the block and a well-formed mask."""
    for index, site in enumerate(_scudo_sites(locator)):
        _check_scudo_site(index, site)
    names = locator.params.get("mapping_names", [])
    if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
        raise RecipeError("scudo_block mapping_names must be a list of mapping names")
    if locator.params.get("fallback", "anonymous") not in SCUDO_BLOCK_FALLBACKS:
        raise RecipeError(f"scudo_block fallback must be one of {SCUDO_BLOCK_FALLBACKS}")
    cap = locator.params.get("max_blocks", SCUDO_BLOCK_MAX_BLOCKS)
    if not (_is_int(cap) and cap > 0):
        raise RecipeError("scudo_block max_blocks must be a positive integer")


def _scudo_key_lengths(locator: Locator, default: int) -> Tuple[int, ...]:
    return tuple(sorted({int(key["length"]) for site in locator.params.get("sites") or ()
                         for key in site.get("keys") or ()}))


def has_scudo_blocks(recipe: PluginRecipe) -> bool:
    """Check whether *recipe* has a ``scudo_block`` locator."""
    return any(locator.kind == "scudo_block" for locator in recipe.locators)


def scudo_runtime_source(recipe: PluginRecipe) -> str:
    """The Scudo header codec a plugin inlines, ``""`` without a ``scudo_block`` locator."""
    if not has_scudo_blocks(recipe):
        return ""
    from memdiver.heap.allocators.scudo_header import runtime_source

    return (f"# --- inlined from memdiver.heap.allocators.scudo_header (the learner's codec) "
            f"---\n{runtime_source().rstrip()}\n\n\n")


@dataclass(frozen=True)
class LocatorSpec:
    """One locator kind of the recipe vocabulary.

    ``params``: the ``Locator.params`` keys the v2 template reads; ``check``: render-time
    validation (``None``: nothing to check); ``key_lengths``: candidate key lengths the
    kind adds beyond the decoder's (sizes the inlined oracles); ``anchor``: its pattern
    feeds the YARA rule and ``PATTERN_LENGTH``; ``implemented``: False for a reserved
    kind (parsed, refused at render)."""

    params: Tuple[str, ...] = ()
    check: Optional[Callable[[Locator, Decoder], None]] = None
    key_lengths: Optional[Callable[[Locator, int], Tuple[int, ...]]] = None
    anchor: bool = False
    implemented: bool = True


_RESERVED = LocatorSpec(implemented=False)

#: Every locator kind, implemented ones first (the template's own
#: ``IMPLEMENTED_LOCATORS`` must list the same kinds: tests/test_vol3_recipe_locator_specs.py).
LOCATOR_SPECS: Dict[str, LocatorSpec] = {
    "anchor_regex": LocatorSpec(
        params=("pattern", "key_offset", "key_length", "labels", "alignment", "max_hits",
                "static_ratio"),
        check=_check_anchor_tokens, key_lengths=_anchor_key_lengths, anchor=True),
    "entropy": LocatorSpec(
        params=("mode", "step", "window", "threshold", "block", "block_min_distinct",
                "max_candidates")),
    "pointer_path": LocatorSpec(
        params=("paths",), check=_check_pointer_path_locator,
        key_lengths=_pointer_path_key_lengths),
    "scudo_block": LocatorSpec(
        params=("sites", "mapping_names", "fallback", "max_blocks"),
        check=_check_scudo_block, key_lengths=_scudo_key_lengths),
    "yara": _RESERVED,
    "artifact_window": _RESERVED,
    "aes_schedule": _RESERVED,
    "pubkey_adjacency": _RESERVED,
    "kernel_struct": _RESERVED,
}
IMPLEMENTED_LOCATORS = tuple(kind for kind, spec in LOCATOR_SPECS.items() if spec.implemented)
RESERVED_LOCATORS = tuple(kind for kind, spec in LOCATOR_SPECS.items() if not spec.implemented)

#: Where a pointer path starts, with its validator: a module slot, (``value``) a type
#: tag's occurrences, or (``thread``) a live thread-stack slot named by a frame record or
#: the SP. The template dispatches the same roots (``_path_roots`` + ``_THREAD_DISPATCH``).
POINTER_PATH_ROOT_CHECKS: Dict[str, Callable[[int, Mapping[str, Any]], None]] = {
    "module": _check_module_path,
    "value": _check_value_path,
    "thread": _check_thread_path,
}
POINTER_PATH_ROOTS = tuple(POINTER_PATH_ROOT_CHECKS)


def _docstring_safe(text: str) -> str:
    return text.replace("\\", "/").replace('"""', "'''")


def _raw_literal_safe(text: str, what: str) -> str:
    if "'''" in text or text.endswith("\\"):
        raise RecipeError(f"{what} cannot be embedded in a raw ''' string")
    return text


def _yara_rule(recipe: PluginRecipe) -> str:
    anchors = recipe.anchor_locators()
    if not anchors:
        return ""
    from .yara_exporter import YaraExporter

    params = anchors[0].params
    tokens = str(params["pattern"])
    pattern = {"name": recipe.name, "length": len(tokens.split()),
               "wildcard_pattern": tokens,
               "static_ratio": float(params.get("static_ratio", 0.0))}
    key_offset = int(params.get("key_offset", recipe.decoder.key_offset))
    key_length = int(params.get("key_length", recipe.decoder.key_length))
    return YaraExporter.export(pattern, rule_name=recipe.name,
                               description=recipe.description[:200] or None,
                               key_offset=key_offset, key_length=key_length)


def _pattern_length(recipe: PluginRecipe) -> int:
    anchors = recipe.anchor_locators()
    if anchors:
        return len(str(anchors[0].params["pattern"]).split())
    return recipe.decoder.key_length


def oracle_bundle(recipe: PluginRecipe, *, minimal: bool = True) -> str:
    """The inlined-oracle bundle text for ``recipe`` (``oracles.embed.render_bundle``).

    ``minimal`` (the default) inlines of each primitive only the top-level definitions
    the plugin can reach -- from its oracles, its other primitives and every plugin
    template -- each kept line range pinned by its own sha256
    (``oracles.embed_parts``); ``minimal=False`` inlines every primitive whole.
    """
    kinds = recipe.oracle_kinds()
    if not kinds:
        return _NO_ORACLE_BUNDLE
    from memdiver.oracles.embed import inline_source, render_bundle

    lengths = _candidate_key_lengths(recipe)
    return render_bundle([inline_source(kind, uses=_oracle_uses(recipe, kind, lengths))
                          for kind in kinds], minimal=minimal,
                         consumers=_template_texts() if minimal else ())


def _template_texts() -> Tuple[str, ...]:
    """Every plugin template's text: what the rendered plugin around the bundle may call."""
    return tuple(path.read_text(encoding="utf-8")
                 for path in sorted(TEMPLATE_PATH.parent.glob("*.tmpl")))


def _candidate_key_lengths(recipe: PluginRecipe) -> Tuple[int, ...]:
    """Return the distinct candidate lengths from the decoder and locators."""
    lengths = {recipe.decoder.key_length}
    for locator in recipe.locators:
        key_lengths = LOCATOR_SPECS[locator.kind].key_lengths
        if key_lengths is not None:
            lengths.update(key_lengths(locator, recipe.decoder.key_length))
    return tuple(sorted(lengths))


def _oracle_uses(recipe: PluginRecipe, kind: str, lengths: Tuple[int, ...]) -> list:
    """``[(params, key lengths)]`` of each spec of ``kind``; a sampled spec's params are unknown."""
    return [(None if spec.sample else dict(spec.params), lengths)
            for spec in recipe.oracle_specs() if spec.kind == kind]


def render(recipe: PluginRecipe, *, bundle: Optional[str] = None) -> str:
    """Plugin source for ``recipe``; deterministic for a given recipe + oracle sources.

    ``bundle`` replaces the inlined-oracle bundle (tests pin the template part
    with a placeholder so a change to an oracle module does not churn the pin).
    """
    _check_renderable(recipe)
    values = {
        "NAME": recipe.name,
        "CLASS_NAME": recipe.class_name,
        "DESCRIPTION": _docstring_safe(recipe.description or recipe.name),
        "PATTERN_LENGTH": str(_pattern_length(recipe)),
        "YARA_RULE": _raw_literal_safe(_yara_rule(recipe), "YARA rule"),
        "RECIPE_JSON": _raw_literal_safe(recipe.to_json(), "recipe JSON"),
        "REPORT_RUNTIME": REPORT_TEMPLATE_PATH.read_text(encoding="utf-8"),
        "BUNDLE": oracle_bundle(recipe) if bundle is None else bundle,
        "THREAD_RUNTIME": thread_runtime_source(recipe),
        "THREAD_DISPATCH": _THREAD_DISPATCH if has_thread_paths(recipe) else "",
        "SCUDO_RUNTIME": scudo_runtime_source(recipe),
    }
    values.update(windows_scope_values(recipe))
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    template = _LINE_PLACEHOLDER.sub(lambda m: values[m.group(1)], template)
    source = _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)
    compile(source, f"<vol3 recipe {recipe.name}>", "exec")
    return source


#: A placeholder alone on its line: replaced with the line's newline, so an empty value
#: leaves no blank line (a recipe without that feature renders exactly as before).
_LINE_PLACEHOLDER = re.compile(r"^@@(WINDOWS_[A-Z_]+)@@\n", re.MULTILINE)

#: The module docstring's Scan-target bullet of the Windows adapter.
_WINDOWS_DOC = """\
* ``--pid`` / ``--comm`` on a Windows x64 image (a pointer-path recipe): the
  process from ``windows.pslist`` (``--comm`` matches the image name with or
  without ``.exe``), its own layer restricted to its writable VADs and the
  writable sections of its images; its mappings are its VADs and its thread
  registers the saved user trap frames (the kernel module is built by the
  plugin: vol leaves the optional ``kernel`` unbuilt on a Windows image).
"""
#: ``_process_layers``' Windows branch (None off a Windows image: the Linux path runs).
_WINDOWS_PROCESS_LAYERS = """\
        windows = windows_process_layers(self, pids, comms)
        if windows is not None:
            return windows
"""


#: ``thread_target_registers``' Windows hook when no Windows adapter is inlined.
_NO_WINDOWS_THREADS = '''\
def windows_target_registers(plugin, layer_name):
    """No Windows adapter (the recipe's sources are not Windows x64): never a Windows target."""
    return None


'''
#: Module suffixes that mark a recipe learned on Windows when its provenance does not
#: record the ``source_platform`` (a recipe stored before it did).
_WINDOWS_MODULE_SUFFIXES = (".exe", ".dll")
WINDOWS_FLAVOUR_FULL = "full"
WINDOWS_FLAVOUR_COMPACT = "compact"


def windows_scope_flavour(recipe: PluginRecipe) -> Optional[str]:
    """Which Windows ``--pid`` adapter *recipe* inlines, None for none.

    None without a ``pointer_path`` locator (every root kind needs the target's mappings; a
    thread root its registers) or when its sources are known not to be x86_64 (the adapter
    serves Windows x64 images only; vol has no Windows ARM64 layer). ``compact`` for a recipe
    learned on Windows (``source_platform`` os, else every path module an ``.exe`` / ``.dll``):
    :data:`WINDOWS_PROCESS_TEMPLATE_PATH`, whose maps resolve Windows module names. ``full``
    for every other pointer-path recipe: :data:`WINDOWS_TEMPLATE_PATH`, as before.
    """
    if not any(locator.kind == "pointer_path" for locator in recipe.locators):
        return None
    platform = (recipe.provenance or {}).get("source_platform") or {}
    if platform.get("arch") not in (None, "x86_64"):
        return None
    modules = [name for locator in recipe.locators if locator.kind == "pointer_path"
               for path in locator.params.get("paths") or ()
               for name in (path.get("module"), path.get("frame_module")) if name]
    if platform.get("os") == "windows" or (modules and all(
            str(name).lower().endswith(_WINDOWS_MODULE_SUFFIXES) for name in modules)):
        return WINDOWS_FLAVOUR_COMPACT
    return WINDOWS_FLAVOUR_FULL


def has_windows_scope(recipe: PluginRecipe) -> bool:
    """Check whether *recipe* inlines a Windows ``--pid`` adapter (:func:`windows_scope_flavour`)."""
    return windows_scope_flavour(recipe) is not None


def windows_runtime_source(recipe: PluginRecipe) -> str:
    """The module-level Windows code *recipe* inlines (a stub hook for a thread path without
    an adapter; ``""`` without both)."""
    flavour = windows_scope_flavour(recipe)
    if flavour is None:
        return _NO_WINDOWS_THREADS if has_thread_paths(recipe) else ""
    if flavour == WINDOWS_FLAVOUR_FULL:
        return WINDOWS_TEMPLATE_PATH.read_text(encoding="utf-8")
    source = WINDOWS_PROCESS_TEMPLATE_PATH.read_text(encoding="utf-8")
    if has_thread_paths(recipe):
        source += WINDOWS_THREADS_TEMPLATE_PATH.read_text(encoding="utf-8")
    return source


def windows_scope_values(recipe: PluginRecipe) -> Dict[str, str]:
    """The ``WINDOWS_*`` line placeholders of the template, all ``""`` without an adapter
    (and without a thread path)."""
    runtime = windows_runtime_source(recipe)
    if not has_windows_scope(recipe):
        return {"WINDOWS_DOC": "", "WINDOWS_PROCESS_LAYERS": "", "WINDOWS_RUNTIME": runtime}
    return {"WINDOWS_DOC": _WINDOWS_DOC, "WINDOWS_PROCESS_LAYERS": _WINDOWS_PROCESS_LAYERS,
            "WINDOWS_RUNTIME": runtime}


#: ``_path_roots``' branch for a ``root: thread`` path (rendered only when a recipe has one).
_THREAD_DISPATCH = ('\n        if path.get("root") == "thread":'
                    '\n            return thread_roots(self, layer_name, layer, maps, path, stats)')


def has_thread_paths(recipe: PluginRecipe) -> bool:
    """Check whether any ``pointer_path`` locator of *recipe* holds a ``root: thread`` path."""
    from memdiver.engine.pointer_paths import ROOT_THREAD

    return any(path.get("root") == ROOT_THREAD for locator in recipe.locators
               if locator.kind == "pointer_path" for path in locator.params.get("paths") or ())


def thread_runtime_source(recipe: PluginRecipe) -> str:
    """The module-level thread-root code a plugin inlines, ``""`` without a thread path.

    ``engine.thread_frames``' runtime block (the learner's own frame walk, verbatim),
    ``core.image.thread_regs``' pt_regs block (the extractor's own ``--pid`` register walk,
    verbatim) and the template's thread-root fragment; every other recipe renders exactly
    as before."""
    if not has_thread_paths(recipe):
        return ""
    from memdiver.core.image import thread_regs
    from memdiver.engine.thread_frames import marked_block, runtime_source

    pt_regs = marked_block(thread_regs.__file__, thread_regs.PT_REGS_RUNTIME_BEGIN,
                           thread_regs.PT_REGS_RUNTIME_END)
    fragment = THREAD_TEMPLATE_PATH.read_text(encoding="utf-8")
    return (f"# --- inlined from memdiver.engine.thread_frames (the learner's frame walk) ---\n"
            f"{runtime_source().rstrip()}\n\n\n"
            f"# --- inlined from memdiver.core.image.thread_regs (the extractor's pt_regs walk) "
            f"---\n{pt_regs.rstrip()}\n\n\n{fragment.rstrip()}\n\n\n")


# --------------------------------------------------------------------------
# Emission + self-test
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SelfTestHits:
    """What the emitted plugin reported over the reference data."""

    found: bool
    proven: int
    rows: int
    expected_offset: Optional[int] = None
    expected_offset_reported: Optional[bool] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass(frozen=True)
class EmitResult:
    source: str
    path: Path
    yara_path: Optional[Path]
    recipe: PluginRecipe
    self_test: Optional[SelfTestHits]
    diagnostics: Tuple[Dict[str, Any], ...] = ()


def _plugin_path(recipe: PluginRecipe, output_path: Union[str, Path]) -> Path:
    path = Path(output_path)
    if path.suffix != ".py":
        path = path / f"{recipe.name}.py"
    if not _IDENT.match(path.stem):
        raise RecipeError(f"plugin file stem {path.stem!r} must be a Python identifier "
                          f"(vol loads it as volatility3.plugins.<stem>)")
    return path


def self_test(source: str, reference_data: bytes,
              expected_offset: Optional[int] = None) -> SelfTestHits:
    """Run ``source`` in-process over ``reference_data`` (``vol3_verify.run_over_buffer``)."""
    from memdiver.engine.vol3_verify import run_over_buffer

    report = run_over_buffer(source, reference_data, expected_offset=expected_offset)
    return SelfTestHits(
        found=report.match_count > 0, proven=report.proven_count, rows=report.match_count,
        expected_offset=expected_offset,
        expected_offset_reported=(report.expected_offset_reported
                                  if expected_offset is not None else None))


def emit(recipe: PluginRecipe, reference_data: Optional[bytes],
         output_path: Union[str, Path], strict_anchors: bool = True, *,
         expected_offset: Optional[int] = None,
         before_self_test: Optional[Callable[[], None]] = None) -> EmitResult:
    """Write ``<name>.py`` + ``<name>.recipe.json`` (+ ``<name>.yar``) and self-test.

    ``output_path`` is the plugin file or a directory to write it into.
    ``reference_data`` (skipped when ``None``) is scanned in-process; a failed
    self-test is reported in ``self_test.error``, not raised.
    *before_self_test* runs after the files are written and before the
    self-test (a background job's cancel check); what it raises propagates.
    """
    diagnostics = check_anchors(recipe, strict=strict_anchors)
    source = render(recipe)
    path = _plugin_path(recipe, output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    path.with_name(f"{path.stem}.recipe.json").write_text(recipe.to_json() + "\n",
                                                          encoding="utf-8")
    yara_path = None
    rule = _yara_rule(recipe)
    if rule:
        yara_path = path.with_name(f"{path.stem}.yar")
        yara_path.write_text(rule.rstrip("\n") + "\n", encoding="utf-8")
    result_test = None
    if reference_data is not None:
        if before_self_test is not None:
            before_self_test()
        try:
            result_test = self_test(source, reference_data, expected_offset)
        except Exception as exc:  # reported, not raised: the files are written
            logger.warning("self-test of %s failed: %s", path, exc)
            result_test = SelfTestHits(False, 0, 0, expected_offset, None, repr(exc))
    logger.info("wrote vol3 v2 plugin %s (%d bytes)", path, len(source))
    return EmitResult(source, path, yara_path, recipe, result_test, tuple(diagnostics))


# --------------------------------------------------------------------------
# Builder from real data
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class _Occurrence:
    dump_path: str
    offset: int


def _parse_key(key_hex: str) -> bytes:
    text = re.sub(r"[\s:]", "", str(key_hex)).lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise RecipeError(f"key is not hex: {exc}") from exc
    if not key:
        raise RecipeError("empty key")
    return key


def _keys_per_dump(dump_paths: Sequence[str], key_hex: Union[str, Sequence[str]]) -> List[bytes]:
    if isinstance(key_hex, str):
        return [_parse_key(key_hex)] * len(dump_paths)
    keys = [_parse_key(k) for k in key_hex]
    if len(keys) != len(dump_paths):
        raise RecipeError(f"{len(keys)} keys for {len(dump_paths)} dumps")
    if len({len(k) for k in keys}) != 1:
        raise RecipeError("all keys must have the same length")
    return keys


def locate_occurrences(dump_paths: Sequence[str], keys: Sequence[bytes], *,
                       view: Optional[str] = None,
                       key_material: Optional[Dict[str, Any]] = None,
                       max_offsets: int = 64,
                       is_cancelled: Optional[Callable[[], bool]] = None,
                       opener: Optional[Callable[..., Any]] = None) -> List[_Occurrence]:
    """Find key occurrences up to the offset limit in each capture.

    *is_cancelled* (a background job's) is checked before each dump; true raises
    ``engine.progress.Cancelled``. ``None`` (every other caller) checks nothing.
    *opener* replaces ``open_dump`` (see :func:`recipe_from_located_key`).
    Raise :class:`RecipeError` if no capture contains its key.
    """
    from memdiver.engine.key_location import locate_key_across_dumps
    from memdiver.engine.progress import Cancelled

    found: List[_Occurrence] = []
    for path, key in zip(dump_paths, keys):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        result = locate_key_across_dumps([path], key, view=view, key_material=key_material,
                                         max_offsets=max_offsets, allocator="off",
                                         opener=opener)
        for row in result.present:
            found.extend(_Occurrence(row.dump_path, int(o)) for o in row.offsets)
    if not found:
        raise RecipeError("the key is in none of the supplied dumps")
    return found


def _read_windows(occurrences: Sequence[_Occurrence], key_length: int, context: int, *,
                  view: Optional[str], key_material: Optional[Dict[str, Any]],
                  opener: Optional[Callable[..., Any]] = None
                  ) -> Tuple[List[bytes], int]:
    """Equal-length windows (common padding) around every occurrence; ``(windows, pad_left)``."""
    from memdiver.core.dump_source import open_dump

    opener = opener or open_dump

    view_kw = {} if view is None else {"view": view}
    pad_left = min(context, min(o.offset for o in occurrences))
    by_dump: Dict[str, List[int]] = {}
    for index, occ in enumerate(occurrences):
        by_dump.setdefault(occ.dump_path, []).append(index)
    sizes: Dict[str, int] = {}
    raw: List[bytes] = [b""] * len(occurrences)
    for dump_path, indices in by_dump.items():  # one open (and decrypt) per dump
        with opener(Path(dump_path), **(key_material or {})) as source:
            sizes[dump_path] = int(source.size_for(**view_kw))
            for index in indices:
                start = occurrences[index].offset - pad_left
                raw[index] = bytes(source.read_range(
                    start, pad_left + key_length + context, **view_kw))
    pad_right = max(0, min(min(context, sizes[o.dump_path] - o.offset - key_length)
                           for o in occurrences))
    length = pad_left + key_length + pad_right
    return [data[:length] for data in raw], pad_left


def _static_mask(windows: Sequence[bytes], key_offset: int, key_length: int) -> List[bool]:
    from .static_checker import StaticChecker

    mask, _reference = StaticChecker.check_regions(list(windows))
    mask = list(mask)
    for index in range(key_offset, key_offset + key_length):
        mask[index] = False  # the key is never an anchor
    return mask


def key_derived_material(key: bytes) -> List[Tuple[str, bytes]]:
    """What a kernel or crypto library derives from ``key`` and keeps beside it.

    The AES encryption/decryption schedules (AES-128/192/256) of the key, of
    its XTS halves (any 32 consecutive AES-256 schedule bytes invert to the
    key) and of ``sha256(key)`` -- the dm-crypt ESSIV salt -- each in both u32
    word orders (the kernel's ``crypto_aes_ctx`` and OpenSSL's ``AES_KEY`` on a
    little-endian CPU), plus the key, its halves and ``sha256(key)`` themselves.
    """
    from memdiver.vol3plugins.linux.secrets import aes

    parts = [("key", key)]
    if len(key) in (32, 48, 64):
        half = len(key) // 2
        parts += [("key[:%d]" % half, key[:half]), ("key[%d:]" % half, key[half:])]
    parts.append(("sha256(key)", hashlib.sha256(key).digest()))
    material = []
    for label, part in parts:
        material.append((label, part))
        if len(part) in (16, 24, 32):
            for what, schedule in (("key_enc", aes.expand_key(part)),
                                   ("key_dec", aes.kernel_key_dec(part))):
                material.append((f"{label} aes {what}", schedule))
                material.append((f"{label} aes {what} (u32 swapped)", aes.swap_words(schedule)))
    return material


def _wildcard_key_derived(windows: Sequence[bytes], mask: List[bool],
                          keys: Sequence[bytes]) -> List[Dict[str, Any]]:
    """Wildcard every static run of >= KEY_DERIVED_RUN bytes derived from a located key.

    Unconditional (``allow_high_entropy_context`` does not lift it): such bytes
    are the secret itself in another form, never an anchor.
    """
    grams: Dict[bytes, str] = {}
    for key in set(keys):
        for label, blob in key_derived_material(key):
            for i in range(len(blob) - KEY_DERIVED_RUN + 1):
                grams.setdefault(blob[i:i + KEY_DERIVED_RUN], label)
    found: Dict[str, int] = {}
    for window in windows:
        for i in range(len(window) - KEY_DERIVED_RUN + 1):
            what = grams.get(window[i:i + KEY_DERIVED_RUN])
            if what is None:
                continue
            for j in range(i, i + KEY_DERIVED_RUN):
                if mask[j]:
                    mask[j] = False
                    found[what] = found.get(what, 0) + 1
    if not found:
        return []
    return [{"code": "vol3_recipe.key_derived_context", "severity": "warning",
             "message": f"{sum(found.values())} static byte(s) beside the key are derived "
                        f"from it ({', '.join(sorted(found))}) and were wildcarded",
             "details": {"bytes": found}}]


def entropy_threshold_for(key_length: int) -> float:
    """The entropy locator's default threshold for a ``key_length``-byte window.

    ``core.entropy.default_entropy_threshold`` (4.5 at 32 bytes, 3.63 at 16):
    the same fraction of a random window's expected entropy at every length,
    so a random key passes at the same rate. The template clamps a threshold
    no window of that size can reach (older recipes) the same way.
    """
    from memdiver.core.entropy import default_entropy_threshold

    return round(float(default_entropy_threshold(int(key_length))), 4)


def key_id(key: bytes) -> str:
    """The provenance fingerprint of ``key``: sha256 under :data:`KEY_ID_PREFIX`, never sha256(key)."""
    return hashlib.sha256(KEY_ID_PREFIX + bytes(key)).hexdigest()


def provenance_matches_key(provenance: Mapping[str, Any], key: bytes) -> bool:
    """Check whether a recipe's provenance records ``key``.

    Reads ``key_id_sha256`` and, for recipes written before the domain
    separation (e.g. the committed gocryptfs sample), the legacy ``key_sha256``.
    """
    if key_id(key) in (provenance.get("key_id_sha256") or ()):
        return True
    return hashlib.sha256(bytes(key)).hexdigest() in (provenance.get("key_sha256") or ())


def _inferred_step(occurrences: Sequence[_Occurrence]) -> int:
    """Largest power of two <= MAX_INFERRED_STEP dividing every observed key offset."""
    step = MAX_INFERRED_STEP
    while step > 1 and any(o.offset % step for o in occurrences):
        step //= 2
    return step


def build_oracle_sample(oracle_kind: str, sample_path: Union[str, Path]) -> bytes:
    """Pack the oracle evidence at ``sample_path`` with the format module.

    A directory goes through the module's ``sample_from_vault`` when it has
    one; a file is used as-is when the module accepts it as a packed sample,
    else packed with ``make_sample``.
    """
    from memdiver.oracles import get_format

    module = get_format(oracle_kind)
    path = Path(sample_path)
    if path.is_dir():
        reader = getattr(module, "sample_from_vault", None)
        if reader is None:
            raise RecipeError(f"oracle {oracle_kind} cannot read a directory sample")
        _check_sample_dir(path)
        return reader(str(path))
    raw = path.read_bytes()
    try:
        module.build_oracle({}, raw)
        return raw
    except ValueError:
        return module.make_sample(raw)


def _check_sample_dir(path: Path) -> None:
    """Same bounds as the plugin's ``check_sample_dir``: depth <= 3, <= 10000 files."""
    files = 0
    for root, _dirs, names in os_walk(path):
        depth = len(Path(root).relative_to(path).parts)
        if depth > SAMPLE_DIR_MAX_DEPTH:
            raise RecipeError(f"sample directory {path} is deeper than "
                              f"{SAMPLE_DIR_MAX_DEPTH} levels")
        files += len(names)
        if files > SAMPLE_DIR_MAX_FILES:
            raise RecipeError(f"sample directory {path} holds over "
                              f"{SAMPLE_DIR_MAX_FILES} files")


def _verify_sample(oracle_kind: str, params: Mapping[str, Any], blob: bytes,
                   key: bytes, ctx: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    from memdiver.oracles import get_format, verdict_from

    oracle = get_format(oracle_kind).build_oracle(dict(params), blob)
    verdict = verdict_from(oracle.verify(key, dict(ctx or {})), oracle_kind)
    return {"status": verdict.status, "detail": verdict.detail}


def _class_name_for(name: str) -> str:
    words = [w for w in re.split(r"[^A-Za-z0-9]+", name) if w]
    words = [w for w in words if w.lower() != "memdiver"] or ["Secret"]
    return "MemDiverSynth" + "".join(w[:1].upper() + w[1:] for w in words)


def recipe_name_for(text: Optional[str]) -> str:
    """A recipe ``name`` (a Python identifier) from a free-form pattern/rule name."""
    # ASCII: a unicode ``\W`` keeps letters like ``ö`` that ``_IDENT`` refuses.
    name = re.sub(r"\W", "_", str(text or "").strip(), flags=re.ASCII) or "memdiver_pattern"
    return name if _IDENT.match(name) else "p_" + name


def is_recipe_name(text: str) -> bool:
    """Whether *text* is a recipe ``name`` as it stands: a Python identifier in ASCII.

    The name becomes the plugin's module (``<name>.py``) and, via
    ``_class_name_for``, its class, so :class:`PluginRecipe` refuses anything else.
    """
    return _IDENT.fullmatch(text) is not None


def recipe_from_pattern(pattern: Mapping[str, Any], *, name: str,
                        class_name: Optional[str] = None,
                        description: Optional[str] = None,
                        key_offset: Optional[int] = None, key_length: Optional[int] = None,
                        oracle: Optional[OracleSpec] = None,
                        provenance: Optional[Mapping[str, Any]] = None) -> PluginRecipe:
    """A recipe from a ``PatternGenerator`` pattern dict (the v2 successor of the
    deprecated ``Volatility3Exporter.export``).

    The pattern's ``wildcard_pattern`` is the anchor; the key is cut at ``key_offset`` /
    ``key_length`` (default: the pattern's own, else 0 and the whole pattern, exactly what
    the v1 generator assumed); an entropy locator follows as the fallback the template
    runs only with an oracle (or ``--exhaustive``). ``class_name`` is used when it is an
    identifier, else derived from it (or from ``name``)."""
    tokens = str(pattern.get("wildcard_pattern") or "")
    if not tokens.split():
        raise RecipeError("pattern has no wildcard_pattern to anchor on")
    if key_offset is None:
        key_offset = int(pattern.get("key_offset", 0))
    if key_length is None:
        key_length = int(pattern.get("key_length", pattern.get("length") or len(tokens.split())))
    if not (class_name and _IDENT.match(class_name)):
        class_name = _class_name_for(class_name or name)
    return PluginRecipe(
        name=name, class_name=class_name,
        description=description or f"MemDiver pattern {name}",
        locators=(
            Locator("anchor_regex", {
                "pattern": tokens, "static_ratio": pattern.get("static_ratio", 0.0),
                "max_hits": DEFAULT_MAX_ANCHOR_HITS, "alignment": 1}),
            Locator("entropy", {
                "threshold": entropy_threshold_for(key_length), "mode": "fallback",
                "max_candidates": DEFAULT_MAX_ENTROPY_CANDIDATES}),
        ),
        decoder=Decoder(key_offset, key_length),
        oracle=oracle,
        provenance=dict(provenance or {}),
    )


def recipe_from_located_key(
    dump_paths: Sequence[Union[str, Path]],
    key_hex: Union[str, Sequence[str]],
    *,
    oracle_kind: Optional[str],
    oracle_sample_path: Optional[Union[str, Path]] = None,
    oracle_params: Optional[Mapping[str, Any]] = None,
    oracle_ctx: Optional[Mapping[str, Any]] = None,
    context: int = DEFAULT_CONTEXT,
    name: str = "memdiver_secret",
    class_name: Optional[str] = None,
    description: str = "",
    view: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    min_static_ratio: float = 0.3,
    entropy_threshold: Optional[float] = None,
    entropy_mode: str = "fallback",
    max_anchor_hits: int = DEFAULT_MAX_ANCHOR_HITS,
    max_entropy_candidates: int = DEFAULT_MAX_ENTROPY_CANDIDATES,
    allow_high_entropy_context: bool = False,
    is_cancelled: Optional[Callable[[], bool]] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """Build a recipe from a key located in real captures.

    *is_cancelled* is checked once per dump while the key is located
    (see :func:`locate_occurrences`); ``None`` checks nothing.

    *opener* is called as ``opener(path, **key_material)`` wherever a dump is
    opened (locating, the windows, the reference slice) and used as a context
    manager; the default is ``core.dump_source.open_dump``, one open per step.
    A caller that already holds the dumps open passes its pool's opener
    (``app.key_material.KeyedSources.opener``): an encrypted dump is then
    decrypted once for the whole build.

    ``key_hex`` is one key for every dump, or one key per dump (e.g. several
    runs of the same program, each with its own key). Every occurrence of the
    key becomes a window of ``context`` bytes either side; bytes equal across
    all windows are anchors, the key span is always wildcarded. The entropy
    locator's step is inferred from the observed key alignment. The
    adjacent-secret rule (module docstring) refuses a high-entropy static run
    unless ``allow_high_entropy_context`` or two different keys agree on it.

    Returns ``(recipe, extras)`` where ``extras`` carries what a caller needs
    for :func:`emit`: ``reference_data`` (a slice of the first capture around
    the key), ``expected_offset`` in it, and ``diagnostics``.
    """
    paths = [str(Path(p).expanduser()) for p in dump_paths]
    if not paths:
        raise RecipeError("need at least one dump")
    if context < 0:
        raise RecipeError("context must be non-negative")
    keys = _keys_per_dump(paths, key_hex)
    key_length = len(keys[0])
    occurrences = locate_occurrences(paths, keys, view=view, key_material=key_material,
                                     is_cancelled=is_cancelled, opener=opener)
    anchor = learn_anchor(occurrences, keys, context=context, name=name, view=view,
                          key_material=key_material, opener=opener,
                          min_static_ratio=min_static_ratio,
                          allow_high_entropy_context=allow_high_entropy_context)
    windows, pad_left, pattern = anchor.windows, anchor.pad_left, anchor.pattern
    diagnostics = anchor.diagnostics
    locators = (
        Locator("anchor_regex", anchor.locator_params(max_anchor_hits)),
        _entropy_locator(key_length, occurrences, entropy_threshold, entropy_mode,
                         max_entropy_candidates),
    )
    oracle = _oracle_spec(oracle_kind, oracle_sample_path, oracle_params, keys[0], diagnostics,
                          ctx=oracle_ctx)
    provenance = _provenance(paths, keys, occurrences, context, pad_left, windows, view)
    recipe = PluginRecipe(
        name=name, class_name=class_name or _class_name_for(name),
        description=description or f"Secret located by MemDiver ({key_length}-byte key)",
        locators=locators, decoder=Decoder(pad_left, key_length),
        oracle=oracle, provenance=provenance)
    reference, expected = _reference_slice(occurrences[0], key_length, view, key_material,
                                           opener=opener)
    return recipe, {"reference_data": reference, "expected_offset": expected,
                    "diagnostics": diagnostics, "pattern": pattern}


@dataclass(frozen=True)
class LearnedAnchor:
    """The anchor around a located key: its windows, static mask, pattern, diagnostics."""

    windows: List[bytes]
    pad_left: int
    mask: List[bool]
    pattern: Dict[str, Any]
    diagnostics: List[Dict[str, Any]]

    def locator_params(self, max_anchor_hits: int = DEFAULT_MAX_ANCHOR_HITS) -> Dict[str, Any]:
        """The ``anchor_regex`` locator's params (the key offset is the decoder's)."""
        return {"pattern": self.pattern["wildcard_pattern"],
                "static_ratio": self.pattern["static_ratio"],
                "max_hits": int(max_anchor_hits), "alignment": 1}


def learn_anchor(occurrences: Sequence[_Occurrence], keys: Sequence[bytes], *,
                 context: int = DEFAULT_CONTEXT, name: str = "memdiver_secret",
                 view: Optional[str] = None, key_material: Optional[Dict[str, Any]] = None,
                 opener: Optional[Callable[..., Any]] = None, min_static_ratio: float = 0.3,
                 allow_high_entropy_context: bool = False) -> LearnedAnchor:
    """:func:`recipe_from_located_key`'s anchor: bytes equal in every window around the key.

    Raises :class:`RecipeError` when too few bytes are static and
    :class:`HighEntropyContextError` per the adjacent-secret rule."""
    key_length = len(keys[0])
    windows, pad_left = _read_windows(occurrences, key_length, context, view=view,
                                      key_material=key_material, opener=opener)
    mask = _static_mask(windows, pad_left, key_length)
    derived = _wildcard_key_derived(windows, mask, keys)
    pattern = PatternGenerator.generate(windows[0], mask, name=name,
                                        min_static_ratio=min_static_ratio)
    if pattern is None:
        raise RecipeError(f"too few static bytes around the key for an anchor "
                          f"({sum(mask)}/{len(mask)}); widen the context")
    diagnostics = _builder_diagnostics(occurrences, windows) + derived
    diagnostics.extend(_high_entropy_context_diagnostics(
        windows[0], mask, distinct_keys=len(set(keys)),
        allow=allow_high_entropy_context))
    return LearnedAnchor(windows, pad_left, mask, pattern, diagnostics)


def _entropy_locator(key_length: int, occurrences: Sequence[_Occurrence],
                     threshold: Optional[float], mode: str, max_candidates: int) -> Locator:
    """The entropy locator both builders append (step inferred from the key alignment)."""
    return Locator("entropy", {"threshold": (entropy_threshold_for(key_length)
                                             if threshold is None else float(threshold)),
                               "mode": mode,
                               "step": _inferred_step(occurrences),
                               "max_candidates": int(max_candidates)})


def recipe_from_pointer_paths(
    dump_paths: Sequence[Union[str, Path]],
    key_hex: Union[str, Sequence[str]],
    *,
    oracle_kind: Optional[str],
    oracle_sample_path: Optional[Union[str, Path]] = None,
    oracle_params: Optional[Mapping[str, Any]] = None,
    oracle_ctx: Optional[Mapping[str, Any]] = None,
    name: str = "memdiver_secret",
    class_name: Optional[str] = None,
    description: str = "",
    key_label: Optional[str] = None,
    view: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    entropy_threshold: Optional[float] = None,
    entropy_mode: str = "fallback",
    max_entropy_candidates: int = DEFAULT_MAX_ENTROPY_CANDIDATES,
    is_cancelled: Optional[Callable[[], bool]] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """A recipe whose first locator follows the pointer paths common to every source.

    The sources must be process memory with a VMA listing (``.mdview`` views,
    image-extracted ``.msl``), one key per source (or one for all). Each
    common path is labelled *key_label* (the key's role, e.g. ``enc_c2s``)
    or ``path#k``. The entropy locator stays as a fallback, so the in-process
    self-test over a flat slice can still find a candidate. See
    :func:`recipe_from_located_key` for *opener* and *is_cancelled*.

    Raises :class:`NoPointerPathError` (with the reason) when no path is
    identical in every source.
    """
    paths = [str(Path(p).expanduser()) for p in dump_paths]
    if not paths:
        raise RecipeError("need at least one dump")
    keys = _keys_per_dump(paths, key_hex)
    key_length = len(keys[0])
    occurrences = locate_occurrences(paths, keys, view=view, key_material=key_material,
                                     is_cancelled=is_cancelled, opener=opener)
    learned = _learn_pointer_paths(paths, keys, key_material, opener, is_cancelled)
    if not learned.paths:
        raise NoPointerPathError(f"no pointer path to the key is identical in all "
                                 f"{len(paths)} sources: {learned.reason}")
    labels = pointer_path_labels(len(learned.paths), key_label)
    locators = (
        Locator("pointer_path", {"paths": [p.to_params(label)
                                           for p, label in zip(learned.paths, labels)]}),
        _entropy_locator(key_length, occurrences, entropy_threshold, entropy_mode,
                         max_entropy_candidates),
    )
    diagnostics: List[Dict[str, Any]] = [{
        "code": "vol3_recipe.pointer_path", "severity": "info",
        "message": f"{len(learned.paths)} pointer path(s) to the key are identical in all "
                   f"{len(paths)} sources", "details": learned.summary()}]
    oracle = _oracle_spec(oracle_kind, oracle_sample_path, oracle_params, keys[0], diagnostics,
                          ctx=oracle_ctx)
    provenance = _provenance(paths, keys, occurrences, 0, 0, (), view)
    provenance.update(generator="memdiver.architect.vol3_recipe.recipe_from_pointer_paths",
                      pointer_paths=[p.describe() for p in learned.paths])
    if learned.root_kind is not None:   # Windows heap-bounded precedence / thread stage
        provenance["root_kind"] = learned.root_kind
    platform = source_platform(paths)
    if platform is not None:   # which Windows --pid adapter the plugin inlines (render)
        provenance["source_platform"] = platform
    diagnostics.extend(thread_root_diagnostics({key_label or "path": learned.root_kind}))
    recipe = PluginRecipe(
        name=name, class_name=class_name or _class_name_for(name),
        description=description or f"Secret reached by a pointer path ({key_length}-byte key)",
        locators=locators, decoder=Decoder(0, key_length), oracle=oracle, provenance=provenance)
    reference, expected = _reference_slice(occurrences[0], key_length, view, key_material,
                                           opener=opener)
    return recipe, {"reference_data": reference, "expected_offset": expected,
                    "diagnostics": diagnostics, "pointer_paths": learned.summary()}


#: Diagnostic of a label found only by SP-relative thread paths (fragile).
THREAD_SP_ONLY_CODE = "vol3_recipe.thread_sp_only"


def thread_root_diagnostics(roots: Mapping[str, Optional[str]]) -> List[Dict[str, Any]]:
    """A warning per label whose paths are SP-relative thread paths only (``thread_sp``)."""
    from memdiver.engine.pointer_paths import ROOT_THREAD_SP

    return [{"code": THREAD_SP_ONLY_CODE, "severity": "warning",
             "message": f"{label} is reached only from an offset to a thread's stack pointer: "
                        f"fragile, it holds only while the thread blocks in the same place",
             "details": {"label": label, "root_kind": root}}
            for label, root in roots.items() if root == ROOT_THREAD_SP]


def pointer_path_labels(count: int, key_label: Optional[str]) -> List[str]:
    """One label per kept path: the caller's *key_label* for all, else ``path#k``."""
    return [key_label if key_label else f"path#{k}" for k in range(count)]


def _learn_pointer_paths(paths: Sequence[str], keys: Sequence[bytes],
                         key_material: Optional[Dict[str, Any]],
                         opener: Optional[Callable[..., Any]],
                         is_cancelled: Optional[Callable[[], bool]]) -> Any:
    """The common pointer paths of the opened *paths* by the root precedence
    (``engine.pointer_paths.pointer_precedence``, no value stage).

    Windows minidump sources whose heaps parse first try the heap-bounded module-rooted,
    then value-rooted, then thread-rooted paths (``learn_windows_bounded_paths``); the
    window paths are the fallback there, recorded as ``root_kind`` ``module_window``, and
    the window thread-rooted paths the last one (:func:`with_window_thread_fallback`). Every
    other input is learned exactly as before (``root_kind`` stays ``None``); only when no
    module-rooted path is common and some source carries thread registers are the
    thread-rooted paths tried (learned only when EVERY source carries them, else the
    refusal is named; ``root_kind`` ``thread`` / ``thread_sp``). Without a path, the
    module-rooted result carries every other stage's reason."""
    from contextlib import ExitStack

    from memdiver.engine.pointer_paths import (StageNames, learn_by_precedence,
                                               pointer_precedence)

    # The window / default module stage's reason leads; the bounded stages' combined reason
    # needs no prefix, the thread stage's is "thread-rooted: ...".
    names = StageNames(bounded="", module="module-rooted", value="value-rooted",
                       thread="thread-rooted")
    with ExitStack() as stack:
        sources = _open_pointer_sources(stack, paths, key_material, opener)
        default, bounded = _indexed_pointer_sources(sources, is_cancelled)
        stages = with_window_thread_fallback(
            pointer_precedence(default, bounded, names, value=False, is_cancelled=is_cancelled),
            default, bounded, names.thread, is_cancelled=is_cancelled)
        result = learn_by_precedence(stages, keys)
        if result.learned is not None:
            return result.learned
        return result.explained(names.module)


def with_window_thread_fallback(stages: List[Any], default: Any,
                                 bounded: Optional[Sequence[Any]], name: str, *,
                                 when: Optional[Callable[[], bool]] = None,
                                 is_cancelled: Optional[Callable[[], bool]] = None) -> List[Any]:
    """*stages* (``engine.pointer_paths.pointer_precedence``) with the window thread-rooted
    search appended LAST when a heap-bounded stage leads them.

    ``pointer_precedence`` adds the window thread search only when no heap-bounded stage
    exists. A parsed heap can still hide the key: on Win10 x64 OpenSSH the keys sit in an
    LFH subsegment the NT-heap parser cannot decode (``nt_lfh_subsegment_opaque``), so the
    heap-bounded stage -- its own thread search included -- finds nothing, and the window
    thread search that proves the same chain elsewhere never ran. Appended after every
    other stage, it runs only when all of them found nothing: a case an earlier stage
    solves is unchanged. *when* defaults to "some member carries thread registers"."""
    from memdiver.engine.pointer_paths import any_threads, thread_stage

    if bounded is None:
        return stages
    return list(stages) + [thread_stage(default, name, when=when or any_threads(default),
                                        is_cancelled=is_cancelled)]


def _indexed_pointer_sources(sources: Sequence[Any],
                             is_cancelled: Optional[Callable[[], bool]]
                             ) -> Tuple[List[Any], Optional[List[Any]]]:
    """``(default, bounded)``: every source's member (``member_from_source``) with its
    pointer index and threads, built once; and its heap-bounded Windows member sharing that
    index (``engine.pointer_paths.windows_bounded_members``), ``None`` unless every source
    is a Windows minidump whose heap parses."""
    from memdiver.engine.pointer_alignment import member_from_source
    from memdiver.engine.pointer_paths import IndexedMember, windows_bounded_members
    from memdiver.engine.progress import Cancelled

    default = []
    for source in sources:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        default.append(IndexedMember.of_source(member_from_source(source), source))
    return default, windows_bounded_members(sources, default)


def _open_pointer_sources(stack: Any, paths: Sequence[str],
                          key_material: Optional[Dict[str, Any]],
                          opener: Optional[Callable[..., Any]]) -> List[Any]:
    """*paths* opened on *stack*; :class:`NoPointerPathError` if one has no VMA listing."""
    from memdiver.core.dump_source import open_dump
    from memdiver.core.module_relative import process_vmas

    sources = [stack.enter_context((opener or open_dump)(Path(p), **(key_material or {})))
               for p in paths]
    flat = [_no_vma_listing(Path(p).name, s) for p, s in zip(paths, sources)
            if not process_vmas(s)]
    if flat:
        raise NoPointerPathError(f"pointer paths need process memory with a VMA listing "
                                 f"(.mdview process image views, native, maps-imported or "
                                 f"image-extracted .msl with a VAS map, or minidump .msl "
                                 f"with a module list): {flat}")
    return sources


def _no_vma_listing(name: str, source: Any) -> str:
    """*name*, with the reason when it is a minidump ``.msl`` imported without a module list."""
    from memdiver.msl.source_format import reader_is_minidump_import

    if getattr(source, "format_name", "") == "msl" and \
            reader_is_minidump_import(source.get_reader()):
        return f"{name} (a minidump .msl without a module list)"
    return name


def _oracle_spec(kind: Optional[str], sample_path: Optional[Union[str, Path]],
                 params: Optional[Mapping[str, Any]], key: bytes,
                 diagnostics: List[Dict[str, Any]], *,
                 ctx: Optional[Mapping[str, Any]] = None) -> Optional[OracleSpec]:
    if not kind:
        return None
    ctx = _checked_oracle_ctx(ctx)
    sample = None
    if sample_path is not None:
        blob = build_oracle_sample(kind, sample_path)
        verdict = _verify_sample(kind, params or {}, blob, key, ctx)
        if verdict["status"] != "proven":
            diagnostics.append({"code": "vol3_recipe.sample_does_not_prove_key",
                                "severity": "warning", "message":
                                f"the oracle sample does not prove the located key: "
                                f"{verdict['status']} ({verdict['detail']})"})
        sample = OracleSample.from_bytes(blob)
    return OracleSpec(kind, dict(params or {}), sample, ctx)


def high_entropy_static_runs(reference: bytes, mask: Sequence[bool]) -> List[Tuple[int, int]]:
    """``(start, length)`` of static runs holding a 16-byte window of >= 3.5 bits/byte."""
    from memdiver.core.entropy import shannon_entropy

    found = []
    for start, length in PatternGenerator.find_anchors(list(mask), HIGH_ENTROPY_RUN):
        for index in range(start, start + length - HIGH_ENTROPY_RUN + 1):
            if shannon_entropy(reference[index:index + HIGH_ENTROPY_RUN]) >= HIGH_ENTROPY_BITS:
                found.append((start, length))
                break
    return found


def _high_entropy_context_diagnostics(reference: bytes, mask: Sequence[bool], *,
                                      distinct_keys: int, allow: bool
                                      ) -> List[Dict[str, Any]]:
    runs = high_entropy_static_runs(reference, mask)
    if not runs:
        return []
    details = {"runs": [{"offset": o, "length": n} for o, n in runs],
               "distinct_keys": distinct_keys}
    if distinct_keys >= 2:
        return [{"code": "vol3_recipe.high_entropy_constant", "severity": "info",
                 "message": f"{len(runs)} high-entropy static run(s) in the anchor are "
                            f"identical across {distinct_keys} captures with different "
                            f"keys, so they are program constants, not session secrets",
                 "details": details}]
    message = (f"{len(runs)} high-entropy static run(s) next to the key would be copied "
               f"verbatim into the plugin and may be ANOTHER secret of this session; "
               f"build from >= 2 captures with different keys (a constant survives, a "
               f"secret is wildcarded) or pass allow_high_entropy_context=True")
    if not allow:
        raise HighEntropyContextError(message)
    return [{"code": "vol3_recipe.high_entropy_context", "severity": "warning",
             "message": message, "details": details}]


def _builder_diagnostics(occurrences: Sequence[_Occurrence],
                         windows: Sequence[bytes]) -> List[Dict[str, Any]]:
    diagnostics: List[Dict[str, Any]] = []
    if len(windows) < 2:
        diagnostics.append({
            "code": "vol3_recipe.single_window", "severity": "warning",
            "message": "the static mask comes from ONE window, so every neighbouring "
                       "byte counts as static; add captures (or a dump holding the key "
                       "twice) to wildcard volatile bytes"})
    if len({o.dump_path for o in occurrences}) < 2:
        diagnostics.append({
            "code": "vol3_recipe.single_dump", "severity": "warning",
            "message": "the mask was measured within one capture; anchors may include "
                       "bytes that differ between runs"})
    return diagnostics


def _provenance(paths: Sequence[str], keys: Sequence[bytes],
                occurrences: Sequence[_Occurrence], context: int, pad_left: int,
                windows: Sequence[bytes], view: Optional[str]) -> Dict[str, Any]:
    per_dump: Dict[str, List[int]] = {}
    for occ in occurrences:
        per_dump.setdefault(occ.dump_path, []).append(occ.offset)
    # No absolute paths in a shareable artefact: basename + content digest.
    return {
        "generator": "memdiver.architect.vol3_recipe.recipe_from_located_key",
        "view": view or "default",
        "context": int(context),
        "pad_left": int(pad_left),
        "mask_windows": len(windows),
        "key_length": len(keys[0]),
        # The keys themselves are never written out; their (domain-separated)
        # digests correlate.
        "key_id_sha256": sorted({key_id(k) for k in keys}),
        "dumps": [_provenance_dump(p, digest, per_dump.get(p, []))
                  for p, digest in zip(paths, _dump_digests(paths))],
    }


def source_platform(paths: Sequence[Union[str, Path]]) -> Optional[Dict[str, str]]:
    """``{"os", "arch"}`` (MSL enum names, lower case, e.g. ``windows`` / ``x86_64``) that the
    file header of every source ``.msl`` records; None when any source is not a readable
    ``.msl``, records UNKNOWN, or the sources disagree (the plugin then stays generic)."""
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.reader import MslReader

    found = set()
    for path in paths:
        try:
            with MslReader(Path(path)) as reader:
                header = reader.file_header
            found.add((OSType(header.os_type).name.lower(),
                       ArchType(header.arch_type).name.lower()))
        except Exception:  # not an .msl, unreadable, encrypted without key, unknown enum
            return None
    if len(found) != 1 or "unknown" in next(iter(found)):
        return None
    os_name, arch = found.pop()
    return {"os": os_name, "arch": arch}


def _provenance_dump(path: str, digest: str, offsets: List[int]) -> Dict[str, Any]:
    """One dump's provenance entry; an image-derived capture also records WHAT it is.

    A native ``.msl`` / raw dump keeps exactly ``{name, sha256, offsets}``. For a
    ``.mdview`` the ``sha256`` is the descriptor file's, which says nothing about
    the memory, so ``capture`` adds the image sha256, view kind and pid (an
    extracted ``.msl`` whose note names its image gets the same field).
    """
    entry: Dict[str, Any] = {"name": Path(path).name, "sha256": digest, "offsets": offsets}
    capture = _capture_provenance(path)
    if capture is not None:
        entry["capture"] = capture
    return entry


def _capture_provenance(path: str) -> Optional[Dict[str, Any]]:
    """``{kind, image_sha256, view, pid}`` of an image-derived capture, else ``None``.

    Only a digest leaves here: a descriptor without an image sha256 records
    ``image_sha256: None`` (never the image's absolute path).
    """
    from memdiver.engine.artifact_validation import capture_identity

    identity = capture_identity(path)
    if identity[0] != "view":
        return None
    _kind, image, view, pid = identity
    sha = str(image).lower()
    is_digest = len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)
    return {"kind": "view", "image_sha256": sha if is_digest else None,
            "view": view, "pid": pid}


#: sha256 per (realpath, size, mtime_ns, inode): a re-synthesis over the same
#: multi-GB dumps does not stream them again. Bounded; oldest entry evicted first.
_DIGEST_CACHE: "OrderedDict[Tuple[str, int, int, int], str]" = OrderedDict()
_DIGEST_CACHE_MAX = 256
_DIGEST_CACHE_LOCK = threading.Lock()


def _dump_digests(paths: Sequence[str]) -> List[str]:
    """sha256 of every dump, hashed concurrently (``hashlib`` releases the GIL)
    and memoized per file identity (see :data:`_DIGEST_CACHE`)."""
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=min(4, max(1, len(paths)))) as pool:
        return list(pool.map(_dump_digest, paths))


def _dump_digest(path: Union[str, Path]) -> str:
    from memdiver.core.artifact_util import sha256_streamed

    real = os_path.realpath(str(path))
    stat = os_stat(real)
    identity = (real, stat.st_size, stat.st_mtime_ns, stat.st_ino)
    with _DIGEST_CACHE_LOCK:
        cached = _DIGEST_CACHE.get(identity)
        if cached is not None:
            _DIGEST_CACHE.move_to_end(identity)
            return cached
    digest = sha256_streamed(Path(real))
    with _DIGEST_CACHE_LOCK:
        _DIGEST_CACHE[identity] = digest
        while len(_DIGEST_CACHE) > _DIGEST_CACHE_MAX:
            _DIGEST_CACHE.popitem(last=False)
    return digest


def _reference_slice(occ: _Occurrence, key_length: int, view: Optional[str],
                     key_material: Optional[Dict[str, Any]], span: int = 32 * 1024,
                     opener: Optional[Callable[..., Any]] = None) -> Tuple[bytes, int]:
    """Return bytes around the occurrence and the key offset within that slice."""
    from memdiver.core.dump_source import open_dump

    view_kw = {} if view is None else {"view": view}
    start = max(0, occ.offset - span)
    with (opener or open_dump)(Path(occ.dump_path), **(key_material or {})) as source:
        end = min(int(source.size_for(**view_kw)), occ.offset + key_length + span)
        data = bytes(source.read_range(start, end - start, **view_kw))
    return data, occ.offset - start

