"""A pipeline run's remedy for ``alignment.private_memory_not_comparable``.

The consensus that drops heap memory does not know how the run chose its
method, so the warning carries a generic remedy
(:data:`~memdiver.core.private_memory_alignment.REMEDY_HEAP_METHOD`). A
pipeline run knows: its method record (``method_effective`` /
``method_source`` / ``method_reason_code``, :mod:`memdiver.app.pipeline_method`)
says which of three cases applies, and :func:`pipeline_remedy` picks that
case's remedy from the codes (never from the English ``method_reason``):

* :data:`REMEDY_EXPLICIT_POSITIONAL` -- the caller named ``positional``;
* :data:`REMEDY_POSITIONAL_OPTIONS` -- ``auto`` fell back to ``positional``
  because a positional-only option was set (``remedy_params.options``);
* :data:`REMEDY_NO_HEAP_METHOD` -- ``auto`` kept ``positional`` because no
  heap method fits the dumps (``remedy_params.reason``, with the structured
  ``reason_code`` / ``reason_params`` beside it).

The texts name method values (``auto`` and the heap methods of
:mod:`memdiver.app.heap_methods` that apply: every one, or the one whose cohort
check failed), which every surface takes: the CLI ``--method``, REST / MCP
``method``, and the web reduction method choice (which renders its own words
from ``remedy_code``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.app.heap_methods import HEAP_METHOD_NAMES
from memdiver.app.pipeline_method import (
    METHOD_GO_HEAP,
    METHOD_POSITIONAL,
    METHOD_SCUDO,
    METHOD_WINDOWS_HEAP,
    REASON_GO_MIXED_COHORT,
    REASON_GO_NO_RUNTIME_METADATA,
    REASON_POSITIONAL_OPTIONS,
    REASON_SCUDO_MIXED_COHORT,
    REASON_SCUDO_NOT_DETECTED,
    REASON_WINDOWS_MIXED_COHORT,
    SOURCE_AUTO,
    SOURCE_EXPLICIT,
)
from memdiver.core.private_memory_alignment import PRIVATE_MEMORY_NOT_COMPARABLE, with_remedy

REMEDY_EXPLICIT_POSITIONAL = "explicit_positional"
REMEDY_POSITIONAL_OPTIONS = "positional_options"
REMEDY_NO_HEAP_METHOD = "no_heap_method"

#: ``(remedy_code, remedy text, remedy_params)``.
Remedy = Tuple[str, str, Dict[str, Any]]

#: The heap method whose cohort check an ``auto`` reason code reports; any
#: other code (no allocator, not ``.msl``, encrypted, ...) concerns them all.
_REASON_HEAP_METHOD = {
    REASON_WINDOWS_MIXED_COHORT: METHOD_WINDOWS_HEAP,
    REASON_GO_NO_RUNTIME_METADATA: METHOD_GO_HEAP,
    REASON_GO_MIXED_COHORT: METHOD_GO_HEAP,
    REASON_SCUDO_NOT_DETECTED: METHOD_SCUDO,
    REASON_SCUDO_MIXED_COHORT: METHOD_SCUDO,
}


def pipeline_remedy(record: Mapping[str, Any]) -> Optional[Remedy]:
    """The remedy for a run with method record *record*; ``None`` keeps the generic one.

    Only a ``positional`` run gets one: a heap method does not drop the heap.
    """
    if record.get("method_effective") != METHOD_POSITIONAL:
        return None
    source = record.get("method_source")
    if source == SOURCE_EXPLICIT:
        return _explicit_positional()
    if source != SOURCE_AUTO:
        return None
    code = record.get("method_reason_code")
    params = dict(record.get("method_reason_params") or {})
    if code == REASON_POSITIONAL_OPTIONS:
        return _positional_options([str(o) for o in params.get("options") or []])
    return _no_heap_method(str(record.get("method_reason") or ""), code, params)


def with_pipeline_remedy(diagnostics: Sequence[Mapping[str, Any]],
                         record: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """*diagnostics* with the private-memory warning's remedy fitted to *record*."""
    remedy = pipeline_remedy(record)
    return [with_remedy(d, *remedy)
            if remedy is not None and d.get("code") == PRIVATE_MEMORY_NOT_COMPARABLE
            else dict(d) for d in diagnostics]


def _either(names: Sequence[str], conjunction: str = "or") -> str:
    """``a``, ``a or b``, ``a, b or c``."""
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} {conjunction} {names[-1]}"


def _explicit_positional() -> Remedy:
    text = ("The positional method cannot pair heaps across processes: re-run with "
            f"method auto, which picks a heap method ({_either(HEAP_METHOD_NAMES)}) "
            "when the dumps support one, or name that heap method directly.")
    return REMEDY_EXPLICIT_POSITIONAL, text, {}


def _positional_options(options: List[str]) -> Remedy:
    text = (f"Method auto fell back to positional because of these options: "
            f"{', '.join(options)}. Heap methods do not support them: drop them and "
            f"re-run with method auto or a heap method ({_either(HEAP_METHOD_NAMES)}).")
    return REMEDY_POSITIONAL_OPTIONS, text, {"options": options}


def _no_heap_method(reason: str, code: Optional[str],
                    params: Dict[str, Any]) -> Remedy:
    method = _REASON_HEAP_METHOD.get(code) if code else None
    cannot = (f"{method} cannot" if method else
              f"none of {_either(HEAP_METHOD_NAMES, 'and')} can")
    text = (f"No heap method fits these dumps ({reason}), so {cannot} "
            "pair their heaps: use a known-key route (anchor or keylog) for keys "
            "stored on the heap.")
    return REMEDY_NO_HEAP_METHOD, text, {"reason": reason, "reason_code": code,
                                         "reason_params": params}
