"""Which locator a synthesized plugin finds its key with (``synthesize_vol3_plugin(locator=)``).

* ``anchor_regex``: the byte pattern around the key
  (``architect.vol3_recipe.recipe_from_located_key``), as before.
* ``pointer_path``: the pointer chains from a module global to the key that
  are identical in every source (``recipe_from_pointer_paths``). When no
  such chain exists the anchor builder runs instead and a diagnostic says why.
* ``auto`` (default): the anchor first; when it is refused (too few static
  bytes: sibling sessions in different heap-layout families, a key followed
  by its varying schedule) and the sources are >= 2 process views of
  sibling processes, the pointer path. The diagnostic names the anchor's
  refusal. When both fail, the anchor's error is raised with both reasons.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Tuple

LOCATOR_AUTO = "auto"
LOCATOR_ANCHOR = "anchor_regex"
LOCATOR_POINTER_PATH = "pointer_path"
SYNTH_LOCATORS = (LOCATOR_AUTO, LOCATOR_ANCHOR, LOCATOR_POINTER_PATH)
POINTER_PATH_CHOSEN_CODE = "synth.vol3_plugin.pointer_path_chosen"
POINTER_PATH_FALLBACK_CODE = "synth.vol3_plugin.pointer_path_fallback"

Built = Tuple[Any, Dict[str, Any]]


def is_known_locator(locator: Optional[str]) -> bool:
    return (locator or LOCATOR_AUTO) in SYNTH_LOCATORS


def choose_recipe(locator: Optional[str], anchor: Callable[[], Built],
                  pointer: Callable[[], Built], siblings: Callable[[], bool]) -> Built:
    """Build with the requested *locator*; *anchor* / *pointer* are the two builders.

    *siblings()* says whether the sources are >= 2 process views with VMA
    listings (only asked when ``auto`` falls back). Builder errors are
    ``vol3_recipe.RecipeError`` subclasses and propagate as such.
    """
    locator = locator or LOCATOR_AUTO
    if locator == LOCATOR_ANCHOR:
        return anchor()
    if locator == LOCATOR_POINTER_PATH:
        return _pointer_or_anchor(anchor, pointer)
    return _anchor_or_pointer(anchor, pointer, siblings)


def _pointer_or_anchor(anchor: Callable[[], Built], pointer: Callable[[], Built]) -> Built:
    from memdiver.architect.vol3_recipe import NoPointerPathError

    try:
        return pointer()
    except NoPointerPathError as exc:
        recipe, extras = anchor()
        _note(extras, POINTER_PATH_FALLBACK_CODE, "warning",
              f"pointer_path was requested but {exc}; the anchor locator is used instead")
        return recipe, extras


def _anchor_or_pointer(anchor: Callable[[], Built], pointer: Callable[[], Built],
                       siblings: Callable[[], bool]) -> Built:
    from memdiver.architect.vol3_recipe import RecipeError

    try:
        return anchor()
    except RecipeError as exc:
        if not siblings():
            raise
        try:
            recipe, extras = pointer()
        except RecipeError as pointer_exc:
            raise type(exc)(f"{exc}; pointer_path fallback: {pointer_exc}") from exc
        _note(extras, POINTER_PATH_CHOSEN_CODE, "info",
              f"the anchor locator was refused ({exc}); the plugin finds the key by its "
              f"pointer path instead")
        return recipe, extras


def _note(extras: Dict[str, Any], code: str, severity: str, message: str) -> None:
    extras["diagnostics"] = list(extras.get("diagnostics") or []) + [
        {"code": code, "severity": severity, "message": message}]


def sibling_process_sources(sources: Any) -> bool:
    """>= 2 open sources, every one process memory with a VMA listing."""
    from memdiver.core.module_relative import alignment_vmas

    sources = list(sources)
    return len(sources) >= 2 and all(alignment_vmas(s) for s in sources)
