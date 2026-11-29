"""The options a heap-block pipeline method refuses, shared by every surface.

The Windows heap method (``windows_heap``), the Android Scudo method
(``scudo``) and the Go heap method (``go_heap``) compare heap blocks / chunks /
slots across runs instead of building a positional consensus, so the options built on one (N-sweep, escalation, region
filter, reduce knobs) and the Volatility 3 plugin cannot apply. The REST
``POST /api/pipeline/run`` refuses an EXPLICIT request for any of them through
:func:`refuse_heap_block_options` for all three methods, and the library / CLI
/ MCP ``pipeline_run`` do the same for ``windows_heap`` and ``go_heap``, so
every surface answers with the same code and message. (``pipeline_run`` does
not offer ``scudo``: it rejects that method name before any option check.) An option left unset is not a
request: escalation and the plugin, on by default for a positional run, are
silently off for a heap-block method (:func:`resolve_escalate`,
:func:`resolve_emit`).
"""

from __future__ import annotations

import importlib
from typing import Iterable, NamedTuple, Optional

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .vocabulary import DEFAULT_ESCALATE

__all__ = [
    "HEAP_BLOCK_METHODS", "POSITIONAL_ONLY_OPTIONS", "plugin_requested",
    "refuse_heap_block_options", "resolve_emit", "resolve_escalate",
]

#: Positional-only option names, in the order a refusal lists them.
POSITIONAL_ONLY_OPTIONS = ("nsweep", "escalate", "region_filter", "reduce")

#: The heap-block methods (``tools_pipeline_windows`` / ``tools_pipeline_android`` /
#: ``goheap_reduce``).
HEAP_BLOCK_METHODS = ("windows_heap", "scudo", "go_heap")


class _Method(NamedTuple):
    label: str
    compares: str
    plugin_code: str
    plugin_message: str
    option_code: str


#: method -> (producer module, label, what it compares).
_METHODS = {
    "windows_heap": ("tools_pipeline_windows", "the Windows heap method", "whole heap blocks"),
    "scudo": ("tools_pipeline_android", "the Android Scudo method", "whole heap chunks"),
    # Go slots DO carry a per-byte variance (span pairing is a true
    # correspondence), but only inside a slab of paired slots, never along the
    # reference's address space the positional options and the plugin read.
    "go_heap": ("goheap_reduce", "the Go heap method", "Go heap slots paired by span"),
}


def _method(method: str) -> _Method:
    """The method's refusal vocabulary, from its producer module (imported lazily)."""
    module, label, compares = _METHODS[method]
    producer = importlib.import_module(f"memdiver.app.{module}")
    return _Method(label, compares, producer.PLUGIN_UNSUPPORTED_CODE,
                   producer.PLUGIN_UNSUPPORTED_MESSAGE, producer.UNSUPPORTED_OPTION_CODE)


def plugin_requested(emit: object) -> bool:
    """Whether *emit* EXPLICITLY asks for the plugin, on every surface.

    ``True`` or a plugin params object is a request: it pins ``positional``
    under ``auto`` and is refused with a heap-block method. Unset (``None``)
    and declined (``False``) are neutral: a heap-block method emits nothing
    anyway, so declining the plugin never steers the method choice.
    """
    return emit is not None and emit is not False


def refuse_heap_block_options(method: str, *, plugin: bool, options: Iterable[str]) -> None:
    """Refuse an explicit plugin request, then every explicit positional-only option.

    *options* names the positional-only options the caller EXPLICITLY asked for
    (any of :data:`POSITIONAL_ONLY_OPTIONS`); they are listed in that order.
    """
    spec = _method(method)
    if plugin:
        raise CapabilityError(spec.plugin_message, category=ErrorCategory.INVALID_INPUT,
                              code=spec.plugin_code)
    requested = set(options)
    unsupported = [name for name in POSITIONAL_ONLY_OPTIONS if name in requested]
    if unsupported:
        raise CapabilityError(
            f"{spec.label} compares {spec.compares} and has no positional consensus, "
            f"so these options do not apply: {', '.join(unsupported)}",
            category=ErrorCategory.INVALID_INPUT, code=spec.option_code,
            details={"options": unsupported})


def resolve_escalate(requested: Optional[bool], *, heap_blocks: bool) -> bool:
    """Unset escalation is ``DEFAULT_ESCALATE`` positionally and off for heap blocks."""
    if requested is None:
        return DEFAULT_ESCALATE and not heap_blocks
    return bool(requested)


def resolve_emit(requested: Optional[bool], *, heap_blocks: bool) -> bool:
    """Unset plugin generation is on positionally and off for heap blocks."""
    if requested is None:
        return not heap_blocks
    return bool(requested)
