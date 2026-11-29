"""Build one Volatility plugin recipe for several labelled keys.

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

With ``fallbacks=True`` (what synthesis passes) a label without a common
module-rooted path falls back, per label, to a common VALUE-ROOTED path
(``engine.pointer_paths.ValueRootedPath``: the referrer object is found by a
type tag into the module's read-only data, e.g. a Go key held only by heap
objects and goroutine stacks), then to a labelled ANCHOR (the bytes around the
key, ``vol3_recipe.learn_anchor``). A label is refused only when all three fail,
with every reason; the recipe only when no label has any locator.

On Windows minidump ``.msl`` sources whose segment / NT heap parses, two stages
run first, over the heap's real blocks: a heap-bounded module-rooted path, then a
heap-bounded value-rooted path (a static-data anchor such as OpenSSH's
``sshenc.cipher`` -> ssh.exe's cipher table); only then the window paths above.
The kept label records its ``root_kind`` (``module`` / ``value`` /
``module_window``) in the provenance and the extra ``label_roots``. Every other
input runs the chain exactly as before and records nothing new.

Thread-rooted paths (``engine.thread_paths``: a live thread-stack slot named by a frame
record's return address, else by its offset from the SP) come after the value-rooted ones
and before the window or anchor fallback. On Windows they form the third heap-bounded
stage, and the window thread search also runs after the window module / value stages
when the heap parses but its stages find nothing (the key in an opaque LFH block, Win10
x64 OpenSSH). For other captures, the search tries them when any source records thread
registers. A common path requires usable thread context in every source. A label
found that way is ``thread_path`` with ``root_kind`` ``thread`` (frame-anchored) or
``thread_sp`` (SP-relative only, fragile: a warning diagnostic says so).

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
    thread_root_diagnostics,
    with_window_thread_fallback,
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
    anchor_quality,
    check_label,
    key_id,
    learn_anchor,
    locate_occurrences,
    source_platform,
)

GENERATOR = "memdiver.architect.vol3_recipe_multikey.recipe_from_labelled_pointer_paths"
REFUSED_LABEL_CODE = "vol3_recipe.pointer_path_label_refused"
FALLBACK_LABEL_CODE = "vol3_recipe.label_locator_fallback"
#: How a kept label is found (``fallbacks=True``), in the order they are tried.
LABEL_POINTER_PATH, LABEL_VALUE_PATH, LABEL_ANCHOR = "pointer_path", "value_path", "anchor"
#: A label found by thread-rooted pointer paths (``engine.thread_paths``).
LABEL_THREAD_PATH = "thread_path"
#: The Windows heap-bounded stages (one stage of the precedence; never a label's locator).
LABEL_HEAP_BOUNDED = "heap-bounded"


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
    #: ``fallbacks=True``: how the label is found and, for an anchor, its locator params.
    how: str = LABEL_POINTER_PATH
    anchor: Optional[Dict[str, Any]] = None
    anchor_diagnostics: Tuple[Dict[str, Any], ...] = ()
    #: Windows heap-bounded precedence only: the paths' root kind
    #: (``engine.pointer_paths.ROOT_*``); ``None`` (and unrecorded) everywhere else.
    root: Optional[str] = None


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
    fallbacks: bool = False,
) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """Build one recipe for all labels whose keys can be located.

    *labelled* holds one :class:`LabelledKey` per role (labels unique). The
    sources are process memory with a VMA listing, as for
    ``vol3_recipe.recipe_from_pointer_paths``. Extras as there, plus
    ``refused_labels`` ``{label: reason}``. *fallbacks* adds the per-label
    value-rooted path / anchor fallbacks (module docstring) and the extra
    ``label_locators`` ``{label: how}``.
    """
    paths = [str(Path(p).expanduser()) for p in dump_paths]
    _check_labelled(paths, labelled)
    if fallbacks:
        return _recipe_with_fallbacks(paths, labelled, name=name, class_name=class_name,
                                      description=description, view=view,
                                      key_material=key_material,
                                      max_entropy_candidates=max_entropy_candidates,
                                      is_cancelled=is_cancelled, opener=opener)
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
        self._sources: List[Any] = []
        self._bounded: Optional[List[Any]] = None
        self._bounded_built = False

    def learn(self, keys: Sequence[bytes]) -> Any:
        """``engine.pointer_paths.learn_paths_from_indexed`` for one label's *keys*."""
        from memdiver.engine.pointer_paths import learn_paths_from_indexed

        return learn_paths_from_indexed(self._built(), keys, is_cancelled=self._is_cancelled)

    def learn_value(self, keys: Sequence[bytes]) -> Any:
        """``engine.pointer_paths.learn_value_paths_from_indexed`` for one label's *keys*."""
        from memdiver.engine.pointer_paths import learn_value_paths_from_indexed

        return learn_value_paths_from_indexed(self._built(), keys,
                                              is_cancelled=self._is_cancelled)

    def learn_bounded(self, keys: Sequence[bytes]) -> Optional[Any]:
        """``engine.pointer_paths.learn_windows_bounded_paths`` for one label's *keys*;
        ``None`` unless every source is a Windows minidump whose heap parses."""
        from memdiver.engine.pointer_paths import learn_windows_bounded_paths

        bounded = self.bounded()
        if bounded is None:
            return None
        return learn_windows_bounded_paths(bounded, keys, is_cancelled=self._is_cancelled)

    def bounded(self) -> Optional[List[Any]]:
        """The sources' heap-bounded Windows members (built once, sharing the default
        members' pointer indexes and threads), or ``None``."""
        from memdiver.engine.pointer_paths import windows_bounded_members

        if not self._bounded_built:
            default = self._built()
            self._bounded = windows_bounded_members(self._sources, default)
            self._bounded_built = True
        return self._bounded

    def stages(self, sources: int) -> List[Any]:
        """Return the ordered pointer searches for one label.

        Try heap-bounded Windows paths when available, then module and value
        paths. Add a thread search that can run when a source carries thread
        registers: after the value stage, and with a heap-bounded stage also
        last, for a heap that parses but hides the key
        (:func:`vol3_recipe.with_window_thread_fallback`).
        """
        from memdiver.engine.pointer_paths import StageNames, pointer_precedence

        try:
            bounded = self.bounded()
        except NoPointerPathError:
            bounded = None      # the module stage reports the same error
        names = StageNames(bounded=LABEL_HEAP_BOUNDED, module=LABEL_POINTER_PATH,
                           value=LABEL_VALUE_PATH, thread=LABEL_THREAD_PATH)
        stages = pointer_precedence(
            self._built, bounded, names, value=True, is_cancelled=self._is_cancelled,
            learners={"bounded": self.learn_bounded,
                      "module": _stage_learner(self.learn, sources),
                      "value": _stage_learner(self.learn_value, sources)},
            thread_when=self._has_threads)
        return with_window_thread_fallback(stages, self._built, bounded, names.thread,
                                           when=self._has_threads,
                                           is_cancelled=self._is_cancelled)

    def _has_threads(self) -> bool:
        """Check whether any source carries thread registers (``False`` when none opens)."""
        try:
            return any(source.threads is not None for source in self._built())
        except NoPointerPathError:
            return False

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
            built.append(IndexedMember.of_source(member_from_source(source), source))
            self._sources.append(source)
        return built


def _stage_learner(learn: Callable[[Sequence[bytes]], Any],
                   sources: int) -> Callable[[Sequence[bytes]], Any]:
    """*learn* with the multi-key chain's reason: ``no path is identical in all N sources``."""
    def run(keys: Sequence[bytes]) -> Any:
        from memdiver.engine.pointer_paths import LearnedPaths

        learned = learn(keys)
        if learned.paths:
            return learned
        return LearnedPaths([], list(getattr(learned, "per_source", None) or []),
                            f"no path is identical in all {sources} sources: {learned.reason}")
    return run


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
    return diagnostics + _refused_diagnostics(refused)


def _refused_diagnostics(refused: Mapping[str, str]) -> List[Dict[str, Any]]:
    return [{"code": REFUSED_LABEL_CODE, "severity": "warning",
             "message": f"label {label} is not in the plugin: {reason}",
             "details": {"label": label, "reason": reason}}
            for label, reason in refused.items()]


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
    platform = source_platform(paths)
    if platform is not None:   # which Windows --pid adapter the plugin inlines (render)
        provenance["source_platform"] = platform
    return provenance


# -- per-label fallbacks (fallbacks=True) ---------------------------------------------


def _recipe_with_fallbacks(paths: Sequence[str], labelled: Sequence[LabelledKey], *,
                           name: str, class_name: Optional[str], description: str,
                           view: Optional[str], key_material: Optional[Dict[str, Any]],
                           max_entropy_candidates: int,
                           is_cancelled: Optional[Callable[[], bool]],
                           opener: Optional[Callable[..., Any]]
                           ) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """:func:`recipe_from_labelled_pointer_paths` with the per-label fallback chain."""
    with ExitStack() as stack:
        indexed = _IndexedSources(stack, paths, key_material, opener, is_cancelled)
        kept, refused = [], {}
        for item in labelled:
            learned, reason = _learn_label_with_fallbacks(paths, item, name, view, key_material,
                                                          is_cancelled, opener, indexed)
            if learned is None:
                refused[item.label] = reason
            else:
                kept.append(learned)
    if not kept:
        raise NoPointerPathError(f"no label has a pointer path identical in all {len(paths)} "
                                 f"sources or an anchor: " + _reasons(refused))
    diagnostics = _fallback_diagnostics(kept, refused, len(paths))
    diagnostics.extend(thread_root_diagnostics({k.item.label: k.root for k in kept}))
    first = kept[0]
    key_length = len(first.keys[0])
    label_oracles = {k.item.label: _label_specs(k, diagnostics) for k in kept}
    how = {k.item.label: k.how for k in kept}
    provenance = _multikey_provenance(paths, kept, refused, view)
    for k in kept:
        provenance["labels"][k.item.label]["locator"] = k.how
        if k.root is not None:
            provenance["labels"][k.item.label]["root_kind"] = k.root
    recipe = PluginRecipe(
        name=name, class_name=class_name or _class_name_for(name),
        description=description or "Secrets reached by pointer paths or anchors: "
                                   + ", ".join(f"{label} ({h})" for label, h in how.items()),
        locators=_fallback_locators(kept, max_entropy_candidates),
        decoder=Decoder(0, key_length), oracle=label_oracles[first.item.label][0],
        provenance=provenance, label_oracles=label_oracles)
    reference, expected = _reference_slice(first.occurrences[0], key_length, view,
                                           key_material, opener=opener)
    return recipe, {"reference_data": reference, "expected_offset": expected,
                    "diagnostics": diagnostics, "refused_labels": dict(refused),
                    "pointer_paths": {k.item.label: [p.describe() for p in k.paths]
                                      for k in kept},
                    "label_locators": how,
                    **_label_roots(kept)}


def _label_roots(kept: Sequence[_LearnedLabel]) -> Dict[str, Any]:
    """Return the root kinds recorded for kept labels, if any."""
    roots = {k.item.label: k.root for k in kept if k.root is not None}
    return {"label_roots": roots} if roots else {}


def _learn_label_with_fallbacks(paths: Sequence[str], item: LabelledKey, name: str,
                                view: Optional[str], key_material: Optional[Dict[str, Any]],
                                is_cancelled: Optional[Callable[[], bool]],
                                opener: Optional[Callable[..., Any]], indexed: _IndexedSources
                                ) -> Tuple[Optional[_LearnedLabel], str]:
    """``(learned, "")``: the label by the root precedence (:meth:`_IndexedSources.stages`),
    else by its anchor; or ``(None, why)`` naming every stage that ran.

    On Windows minidumps whose heaps parse, the heap-bounded module-rooted, value-rooted and
    thread-rooted paths come first and a window module path is recorded as
    ``module_window``; elsewhere the thread-rooted paths come between the value-rooted path
    and the anchor."""
    from memdiver.engine.pointer_paths import learn_by_precedence

    keys = _keys_per_dump(paths, item.key_hex)
    try:
        occurrences = locate_occurrences(paths, keys, view=view, key_material=key_material,
                                         is_cancelled=is_cancelled, opener=opener)
    except RecipeError as exc:  # the key is in none of the sources: nothing can find it
        return None, str(exc)
    result = learn_by_precedence(indexed.stages(len(paths)), keys,
                                 tolerate=(NoPointerPathError,))
    if result.found is not None and result.stage is not None:
        return _LearnedLabel(item, keys, occurrences, list(result.found.paths),
                             _how(result.stage.name, result.root_kind),
                             root=result.root_kind), ""
    reasons = [f.stage.describe(f.learned) for f in result.failed]
    try:
        params, diagnostics = _label_anchor(occurrences, keys, item.label, name, view,
                                            key_material, opener)
    except RecipeError as exc:
        return None, "; ".join(reasons + [f"{LABEL_ANCHOR}: {exc}"])
    return _LearnedLabel(item, keys, occurrences, [], LABEL_ANCHOR, params,
                         tuple(diagnostics)), ""


def _how(stage: str, root_kind: Optional[str]) -> str:
    """The label's locator: the stage's own name, or for the heap-bounded stages the one
    their root kind names (module -> pointer_path, value -> value_path, else thread_path)."""
    from memdiver.engine.pointer_paths import ROOT_MODULE, ROOT_VALUE

    if stage != LABEL_HEAP_BOUNDED:
        return stage
    return {ROOT_MODULE: LABEL_POINTER_PATH, ROOT_VALUE: LABEL_VALUE_PATH}.get(
        root_kind or "", LABEL_THREAD_PATH)


def _label_anchor(occurrences: Sequence[Any], keys: Sequence[bytes], label: str, name: str,
                  view: Optional[str], key_material: Optional[Dict[str, Any]],
                  opener: Optional[Callable[..., Any]]
                  ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """``recipe_from_located_key``'s anchor for one label: params carry key offset / length."""
    anchor = learn_anchor(occurrences, keys, name=name, view=view, key_material=key_material,
                          opener=opener)
    params = dict(anchor.locator_params(), key_offset=anchor.pad_left,
                  key_length=len(keys[0]), labels=[label])
    quality = anchor_quality(Locator("anchor_regex", params))
    if quality["degenerate"]:
        raise RecipeError(f"the anchor is degenerate ({quality['distinct_bytes']} distinct "
                          f"byte value(s) over {quality['static_bytes']} static bytes)")
    return params, list(anchor.diagnostics)


def _fallback_locators(kept: Sequence[_LearnedLabel], max_entropy_candidates: int
                       ) -> Tuple[Locator, ...]:
    """Every pathed label in one ``pointer_path`` locator, one anchor per distinct pattern
    (labels merged), then the entropy fallback."""
    locators = []
    pathed = [k for k in kept if k.paths]
    if pathed:
        locators.append(Locator("pointer_path", {"paths": _path_params(pathed)}))
    anchors: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
    for k in kept:
        if k.anchor is None:
            continue
        ident = (k.anchor["pattern"], k.anchor["key_offset"], k.anchor["key_length"])
        merged = anchors.setdefault(ident, dict(k.anchor, labels=[]))
        merged["labels"].append(k.item.label)
    locators.extend(Locator("anchor_regex", params) for params in anchors.values())
    first = kept[0]
    locators.append(_entropy_locator(len(first.keys[0]), first.occurrences, None, "fallback",
                                     max_entropy_candidates))
    return tuple(locators)


def _fallback_diagnostics(kept: Sequence[_LearnedLabel], refused: Mapping[str, str],
                          sources: int) -> List[Dict[str, Any]]:
    pathed = [k for k in kept if k.paths]
    diagnostics = _diagnostics(pathed, {}, sources) if pathed else []
    for k in kept:
        if k.how != LABEL_POINTER_PATH:
            diagnostics.append({
                "code": FALLBACK_LABEL_CODE, "severity": "info",
                "message": f"label {k.item.label} has no common module-rooted pointer path; "
                           f"the plugin finds it by its {k.how.replace('_', ' ')}",
                "details": {"label": k.item.label, "locator": k.how}})
        diagnostics.extend(k.anchor_diagnostics)
    return diagnostics + _refused_diagnostics(refused)
