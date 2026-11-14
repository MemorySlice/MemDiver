"""Multi-key recipes: several labelled keys of one program, found and proven by ONE plugin.

A session often holds more than one secret (SSH: ``enc`` and ``mac`` keys per
direction), and some oracles need several of them in the same pass: the
``packet-residue`` oracle's mode C decrypts a residue packet with an ``enc``
candidate and checks its tag with a ``mac`` candidate from ``ctx["found"]``.
:func:`recipe_from_labelled_pointer_paths` therefore learns one set of pointer
paths PER LABEL (each identical in every learned source) and emits them in one
``pointer_path`` locator, so the plugin reaches every label's key in one scan
and verifies them in one pass.

Each label carries an ordered oracle list (``PluginRecipe.label_oracles``); a
candidate is proven by the first oracle in its label's list that proves it.
A label whose key has no common pointer path is REFUSED (its reason in a
diagnostic and in ``provenance.refused_labels``); the other labels are still
emitted. Only when no label is left is :class:`NoPointerPathError` raised.

The recipe's ``oracle`` is the first kept label's first oracle: it judges
candidates without a label (the entropy fallback the in-process self-test
uses) and is what ``--oracle-sample`` / ``--oracle-param`` override.
"""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .vol3_recipe import (
    DEFAULT_MAX_ENTROPY_CANDIDATES,
    Decoder,
    Locator,
    NoPointerPathError,
    OracleSpec,
    PluginRecipe,
    RecipeError,
    _class_name_for,
    _entropy_locator,
    _keys_per_dump,
    _open_pointer_sources,
    _oracle_spec,
    _provenance,
    _reference_slice,
    check_label,
    key_id,
    locate_occurrences,
)

GENERATOR = "memdiver.architect.vol3_recipe_multikey.recipe_from_labelled_pointer_paths"
REFUSED_LABEL_CODE = "vol3_recipe.pointer_path_label_refused"


@dataclass(frozen=True)
class OracleRequest:
    """One oracle of a label's list: a ``memdiver.oracles`` format + params / sample / ctx."""

    kind: str
    params: Mapping[str, Any] = field(default_factory=dict)
    sample_path: Optional[str] = None
    ctx: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LabelledKey:
    """A key's role (``label``), its bytes per learned source and its ordered oracles."""

    label: str
    key_hex: Union[str, Sequence[str]]
    oracles: Tuple[OracleRequest, ...]

    def __post_init__(self) -> None:
        check_label(self.label)
        object.__setattr__(self, "oracles", tuple(self.oracles))
        if not self.oracles:
            raise RecipeError(f"label {self.label!r} needs at least one oracle")


@dataclass(frozen=True)
class _LearnedLabel:
    item: LabelledKey
    keys: List[bytes]
    occurrences: List[Any]
    paths: List[Any]


def recipe_from_labelled_pointer_paths(
    dump_paths: Sequence[Union[str, Path]],
    labelled: Sequence[LabelledKey],
    *,
    name: str = "memdiver_secrets",
    class_name: Optional[str] = None,
    description: str = "",
    view: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    max_entropy_candidates: int = DEFAULT_MAX_ENTROPY_CANDIDATES,
    is_cancelled: Optional[Callable[[], bool]] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """ONE recipe whose ``pointer_path`` locator reaches every label's key.

    *labelled* holds one :class:`LabelledKey` per role (labels unique). The
    sources are process memory with a VMA listing, as for
    ``vol3_recipe.recipe_from_pointer_paths``. Extras as there, plus
    ``refused_labels`` ``{label: reason}``.
    """
    paths = [str(Path(p).expanduser()) for p in dump_paths]
    _check_labelled(paths, labelled)
    kept, refused = _learn_labels(paths, labelled, view, key_material, is_cancelled, opener)
    if not kept:
        raise NoPointerPathError("no label has a pointer path identical in all "
                                 f"{len(paths)} sources: " + _reasons(refused))
    diagnostics = _diagnostics(kept, refused, len(paths))
    first = kept[0]
    key_length = len(first.keys[0])
    locators = (Locator("pointer_path", {"paths": _path_params(kept)}),
                _entropy_locator(key_length, first.occurrences, None, "fallback",
                                 max_entropy_candidates))
    label_oracles = {k.item.label: _label_specs(k, diagnostics) for k in kept}
    recipe = PluginRecipe(
        name=name, class_name=class_name or _class_name_for(name),
        description=description or "Secrets reached by pointer paths: "
                                   + ", ".join(k.item.label for k in kept),
        locators=locators, decoder=Decoder(0, key_length),
        oracle=label_oracles[first.item.label][0],
        provenance=_multikey_provenance(paths, kept, refused, view),
        label_oracles=label_oracles)
    reference, expected = _reference_slice(first.occurrences[0], key_length, view,
                                           key_material, opener=opener)
    return recipe, {"reference_data": reference, "expected_offset": expected,
                    "diagnostics": diagnostics, "refused_labels": dict(refused),
                    "pointer_paths": {k.item.label: [p.describe() for p in k.paths]
                                      for k in kept}}


def _check_labelled(paths: Sequence[str], labelled: Sequence[LabelledKey]) -> None:
    if not paths:
        raise RecipeError("need at least one dump")
    if not labelled:
        raise RecipeError("need at least one labelled key")
    labels = [item.label for item in labelled]
    duplicates = sorted({label for label in labels if labels.count(label) > 1})
    if duplicates:
        raise RecipeError(f"labels must be unique; repeated: {duplicates}")


def _learn_labels(paths: Sequence[str], labelled: Sequence[LabelledKey],
                  view: Optional[str], key_material: Optional[Dict[str, Any]],
                  is_cancelled: Optional[Callable[[], bool]],
                  opener: Optional[Callable[..., Any]]
                  ) -> Tuple[List[_LearnedLabel], Dict[str, str]]:
    """Each label's common paths; a label without one is refused with its reason.

    The sources are opened and indexed once, on the first label that needs them,
    and reused by every later label."""
    with ExitStack() as stack:
        indexed = _IndexedSources(stack, paths, key_material, opener, is_cancelled)
        return _learn_each_label(paths, labelled, view, key_material, is_cancelled, opener,
                                 indexed)


class _IndexedSources:
    """The learned sources opened, checked and pointer-indexed once (lazily) for all labels."""

    def __init__(self, stack: ExitStack, paths: Sequence[str],
                 key_material: Optional[Dict[str, Any]], opener: Optional[Callable[..., Any]],
                 is_cancelled: Optional[Callable[[], bool]]) -> None:
        self._stack, self._paths, self._key_material = stack, paths, key_material
        self._opener, self._is_cancelled = opener, is_cancelled
        self._indexed: Optional[List[Any]] = None
        self._error: Optional[NoPointerPathError] = None

    def learn(self, keys: Sequence[bytes]) -> Any:
        """``engine.pointer_paths.learn_paths_from_indexed`` for one label's *keys*."""
        from memdiver.engine.pointer_paths import learn_paths_from_indexed

        return learn_paths_from_indexed(self._built(), keys, is_cancelled=self._is_cancelled)

    def _built(self) -> List[Any]:
        if self._error is not None:
            raise self._error
        if self._indexed is None:
            try:
                self._indexed = self._build()
            except NoPointerPathError as exc:
                self._error = exc
                raise
        return self._indexed

    def _build(self) -> List[Any]:
        from memdiver.engine.pointer_alignment import member_from_source
        from memdiver.engine.pointer_paths import IndexedMember
        from memdiver.engine.progress import Cancelled

        built = []
        for source in _open_pointer_sources(self._stack, self._paths, self._key_material,
                                            self._opener):
            if self._is_cancelled is not None and self._is_cancelled():
                raise Cancelled()
            built.append(IndexedMember.of(member_from_source(source)))
        return built


def _learn_each_label(paths: Sequence[str], labelled: Sequence[LabelledKey],
                      view: Optional[str], key_material: Optional[Dict[str, Any]],
                      is_cancelled: Optional[Callable[[], bool]],
                      opener: Optional[Callable[..., Any]], indexed: _IndexedSources
                      ) -> Tuple[List[_LearnedLabel], Dict[str, str]]:
    kept: List[_LearnedLabel] = []
    refused: Dict[str, str] = {}
    for item in labelled:
        keys = _keys_per_dump(paths, item.key_hex)
        try:
            occurrences = locate_occurrences(paths, keys, view=view, key_material=key_material,
                                             is_cancelled=is_cancelled, opener=opener)
            learned = indexed.learn(keys)
        except NoPointerPathError as exc:
            refused[item.label] = str(exc)
            continue
        except RecipeError as exc:  # e.g. the key is in none of the sources
            refused[item.label] = str(exc)
            continue
        if not learned.paths:
            refused[item.label] = f"no pointer path is identical in all {len(paths)} " \
                                  f"sources: {learned.reason}"
            continue
        kept.append(_LearnedLabel(item, keys, occurrences, list(learned.paths)))
    return kept, refused


def _reasons(refused: Mapping[str, str]) -> str:
    return "; ".join(f"{label}: {reason}" for label, reason in refused.items())


def _path_params(kept: Sequence[_LearnedLabel]) -> List[Dict[str, Any]]:
    """Every label's paths, each with its own ``key_length`` (labels may differ)."""
    return [dict(path.to_params(k.item.label), key_length=len(k.keys[0]))
            for k in kept for path in k.paths]


def _label_specs(learned: _LearnedLabel, diagnostics: List[Dict[str, Any]]
                 ) -> Tuple[OracleSpec, ...]:
    """The label's oracles as recipe specs; a sample is checked against the first key."""
    specs = []
    for request in learned.item.oracles:
        spec = _oracle_spec(request.kind, request.sample_path, request.params,
                            learned.keys[0], diagnostics, ctx=request.ctx)
        if spec is not None:
            specs.append(spec)
    return tuple(specs)


def _diagnostics(kept: Sequence[_LearnedLabel], refused: Mapping[str, str],
                 sources: int) -> List[Dict[str, Any]]:
    diagnostics: List[Dict[str, Any]] = [{
        "code": "vol3_recipe.pointer_path", "severity": "info",
        "message": f"{sum(len(k.paths) for k in kept)} pointer path(s) for "
                   f"{len(kept)} label(s) are identical in all {sources} sources",
        "details": {"labels": {k.item.label: [p.describe() for p in k.paths] for k in kept}}}]
    for label, reason in refused.items():
        diagnostics.append({"code": REFUSED_LABEL_CODE, "severity": "warning",
                            "message": f"label {label} is not in the plugin: {reason}",
                            "details": {"label": label, "reason": reason}})
    return diagnostics


def _multikey_provenance(paths: Sequence[str], kept: Sequence[_LearnedLabel],
                         refused: Mapping[str, str], view: Optional[str]) -> Dict[str, Any]:
    """The first label's dump provenance, plus every label's key ids and paths (never keys)."""
    first = kept[0]
    provenance = _provenance(paths, first.keys, first.occurrences, 0, 0, (), view)
    provenance.update(
        generator=GENERATOR,
        key_id_sha256=sorted({key_id(key) for k in kept for key in k.keys}),
        pointer_paths=[p.describe() for k in kept for p in k.paths],
        labels={k.item.label: {"key_length": len(k.keys[0]),
                               "key_id_sha256": sorted({key_id(key) for key in k.keys}),
                               "oracles": [r.kind for r in k.item.oracles],
                               "pointer_paths": [p.describe() for p in k.paths]}
                for k in kept})
    if refused:
        provenance["refused_labels"] = dict(refused)
    return provenance
