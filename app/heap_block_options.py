"""The options a heap-block pipeline method refuses, shared by every surface.

The Windows heap method (``windows_heap``), the Android Scudo method
(``scudo``) and the Go heap method (``go_heap``) compare heap blocks / chunks /
slots across runs instead of building a positional consensus, so the options built on one (N-sweep, escalation, region
filter, reduce knobs) cannot apply. The variance-based Volatility 3 plugin cannot
apply either: a method with its own emitter (Scudo: ``scudo_block``) takes a plugin
request with its template, the others refuse it. The REST
``POST /api/pipeline/run`` and the library / CLI / MCP ``pipeline_run`` refuse
an EXPLICIT request for any of them through :func:`refuse_heap_block_options`
for all three methods, so every surface answers with the same code and
message. An option left unset is not a request: escalation and the plugin, on by default for a positional run, are
silently off for a heap-block method (:func:`resolve_escalate`,
:func:`resolve_emit`).
"""

from __future__ import annotations

from typing import Iterable, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .heap_methods import HEAP_METHOD_NAMES, heap_method_spec
from .vocabulary import DEFAULT_ESCALATE

__all__ = [
    "HEAP_BLOCK_METHODS", "POSITIONAL_ONLY_OPTIONS", "heap_plugin_allowed", "plugin_requested",
    "refuse_heap_block_options", "refuse_invalid_heap_run", "resolve_emit",
    "resolve_escalate",
]

#: Positional-only option names, in the order a refusal lists them.
POSITIONAL_ONLY_OPTIONS = ("nsweep", "escalate", "region_filter", "reduce")

#: The heap-block methods (``app.heap_methods`` declares each one).
HEAP_BLOCK_METHODS = HEAP_METHOD_NAMES


def plugin_requested(emit: object) -> bool:
    """Whether *emit* EXPLICITLY asks for the plugin, on every surface.

    ``True`` or a plugin params object is a request: it pins ``positional``
    under ``auto`` and is refused with a heap-block method. Unset (``None``)
    and declined (``False``) are neutral: a heap-block method emits nothing
    anyway, so declining the plugin never steers the method choice.
    """
    return emit is not None and emit is not False


def refuse_heap_block_options(method: str, *, plugin: bool, options: Iterable[str],
                              template: Optional[str] = None) -> None:
    """Refuse a plugin request the method cannot honour, then every explicit positional-only option.

    A method with its own plugin emitter (``HeapMethodSpec.emits_plugin``: Scudo)
    takes a plugin request with one of its ``plugin_templates`` (*template*
    ``None`` is the default ``"auto"``); a method without one refuses any plugin
    request. *options* names the positional-only options the caller EXPLICITLY
    asked for (any of :data:`POSITIONAL_ONLY_OPTIONS`); they are listed in that order.
    """
    spec = heap_method_spec(method)
    if plugin and not heap_plugin_allowed(method, template):
        raise CapabilityError(spec.plugin_message, category=ErrorCategory.INVALID_INPUT,
                              code=spec.plugin_code)
    requested = set(options)
    unsupported = [name for name in POSITIONAL_ONLY_OPTIONS if name in requested]
    if unsupported:
        raise CapabilityError(
            f"{spec.option_title} compares {spec.compares} and has no positional consensus, "
            f"so these options do not apply: {', '.join(unsupported)}",
            category=ErrorCategory.INVALID_INPUT, code=spec.option_code,
            details={"options": unsupported})


def heap_plugin_allowed(method: str, template: Optional[str] = None) -> bool:
    """Whether heap method *method* emits a plugin with emit *template* (``None``: ``auto``)."""
    spec = heap_method_spec(method)
    return spec.emits_plugin and (template or "auto") in spec.plugin_templates


def refuse_invalid_heap_run(method: str, *, plugin: bool, options: Iterable[str],
                            dump_paths: Sequence[str], key_sizes: Sequence[int],
                            mixed_ok: bool, template: Optional[str] = None) -> None:
    """Refuse what heap method *method* cannot run, before any worker starts.

    The option refusals of :func:`refuse_heap_block_options`, then the
    method's dump checks that need no heap read (the first dump is the
    reference). Shared by the REST router and the library / CLI / MCP
    ``pipeline_run``, so a bad request is refused alike on every surface.
    """
    refuse_heap_block_options(method, plugin=plugin, options=options, template=template)
    heap_method_spec(method).validate_dumps(dump_paths, dump_paths[0], key_sizes, mixed_ok)


def resolve_escalate(requested: Optional[bool], *, heap_blocks: bool) -> bool:
    """Unset escalation is ``DEFAULT_ESCALATE`` positionally and off for heap blocks."""
    if requested is None:
        return DEFAULT_ESCALATE and not heap_blocks
    return bool(requested)


def resolve_emit(requested: Optional[bool], *, heap_blocks: bool) -> bool:
    """Unset plugin generation is on positionally and off for heap blocks.

    A heap method with its own emitter (Scudo) emits only on an explicit request:
    its test pass runs the plugin on every dump, which is not free."""
    if requested is None:
        return not heap_blocks
    return bool(requested)
