"""Drift guard: key-finder / algorithm / format-oracle names vs the UI vocabularies.

Owners: the algorithm registry (``algorithms.registry``), the key-finder package
(``algorithms.keyfinders``) and ``engine.resources.format_oracle``.

The UI reads three label tables for an algorithm name and a missing key renders
as a raw id (or ``algoLabels.foo``) with no error:

* ``en/keyfinders.json``  ``finders.<name>.label|desc``  (KeyFinders panel)
* ``en/analysis.json``    ``algoLabels.<name>`` / ``algoDescriptions.<name>``
* ``en/wizard.json``      ``algorithms.<name>.label|desc``
"""

from __future__ import annotations

import importlib
import pkgutil

from memdiver.algorithms.registry import get_registry
from memdiver.engine.resources.format_oracle import list_format_kinds
from tests._drift_guard import FRONTEND_SRC, assert_gaps, en_locale, ts_declaration_tokens

#: Missing label keys that exist today, as ``"<table>:<name>"``. Empty: every
#: registered algorithm is fully labelled. Entries must carry a reason.
KNOWN_GAPS: dict = {}

#: Names a locale table may carry that are not registry names (a Match.label a
#: finder emits that differs from its registry name).
def _match_labels() -> set:
    import memdiver.algorithms.keyfinders as package

    labels = set()
    for info in pkgutil.iter_modules(package.__path__):
        module = importlib.import_module(f"{package.__name__}.{info.name}")
        if isinstance(getattr(module, "LABEL", None), str):
            labels.add(module.LABEL)
    return labels


def _registered() -> set:
    return {a.name for a in get_registry().list_all()}


def _finders() -> set:
    from memdiver.app.tools_keyfinders import _finders

    return set(_finders())


def _missing_label_keys() -> set:
    analysis, wizard, finders = en_locale("analysis"), en_locale("wizard"), en_locale("keyfinders")
    gaps = set()
    for name in _registered():
        for table, present in (
            ("analysis.algoLabels", name in analysis["algoLabels"]),
            ("analysis.algoDescriptions", name in analysis["algoDescriptions"]),
            ("wizard.algorithms.label", "label" in wizard["algorithms"].get(name, {})),
            ("wizard.algorithms.desc", "desc" in wizard["algorithms"].get(name, {})),
        ):
            if not present:
                gaps.add(f"{table}:{name}")
    for name in _finders():
        entry = finders["finders"].get(name, {})
        for field in ("label", "desc"):
            if field not in entry:
                gaps.add(f"keyfinders.finders.{field}:{name}")
    return gaps


def test_every_registered_algorithm_and_finder_has_en_labels():
    assert _finders() <= _registered() and _finders(), "key-finder discovery is blind"
    assert_gaps(_missing_label_keys(), set(KNOWN_GAPS), "algorithm / key-finder en labels")


def test_label_tables_name_no_unknown_algorithm():
    known = _registered() | _match_labels()
    analysis, wizard, finders = en_locale("analysis"), en_locale("wizard"), en_locale("keyfinders")
    stale = {
        "analysis.algoLabels": set(analysis["algoLabels"]) - known,
        "analysis.algoDescriptions": set(analysis["algoDescriptions"]) - known,
        "wizard.algorithms": set(wizard["algorithms"]) - known,
        "keyfinders.finders": set(finders["finders"]) - known - {"legend"},
    }
    assert {k: sorted(v) for k, v in stale.items() if v} == {}


def test_frontend_oracle_kinds_equal_backend_formats():
    tokens = ts_declaration_tokens(FRONTEND_SRC / "api" / "vol3.ts",
                                   r"export const KNOWN_ORACLE_KINDS\s*=")
    backend = set(list_format_kinds())
    assert tokens == backend, (
        f"only in TS: {sorted(tokens - backend)}; only in backend: {sorted(backend - tokens)}"
    )
