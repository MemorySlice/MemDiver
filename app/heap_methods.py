"""Register the heap-block methods used by the pipeline and its callers.

A heap-block method (Android Scudo, Windows heap, Go heap) compares heap
blocks / chunks / slots across runs instead of building a positional
consensus. Every surface that knows about these methods -- the pipeline
runner, the library / MCP ``pipeline_run``, the REST router and the CLI
collect sessions -- looks the method up here instead of wiring it by hand:
its labels and refusal codes, its allocator choices and default params, its
no-heap-read dump checks, its producer and its collect-session label.

The producers are named, not imported: :meth:`HeapMethodSpec.producer` and
:meth:`HeapMethodSpec.validate_dumps` import the producer module lazily, so
this module stays cheap to import and cannot form an import cycle with the
producers (which take their own labels from here).
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from types import ModuleType
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from .vocabulary import (
    GOHEAP_ALLOCATOR_CHOICES,
    HEAP_METHOD_NAMES,
    SCUDO_ALLOCATOR_CHOICES,
    WINHEAP_ALLOCATOR_CHOICES,
)

__all__ = [
    "DEFAULT_HEAP_ALLOCATOR",
    "HEAP_METHODS",
    "HEAP_METHOD_NAMES",
    "HeapMethodSpec",
    "MethodLabels",
    "find_heap_method",
    "heap_method_spec",
]

#: Every heap method's default parser hint: detect from the dumps.
DEFAULT_HEAP_ALLOCATOR = "auto"


@dataclass(frozen=True)
class MethodLabels:
    """How one heap-block method names itself in refusals.

    ``prefix`` namespaces the refusal codes (``<prefix>.too_few_dumps``);
    ``title`` is the method's name in prose ("the Scudo method");
    ``msl_reason`` says why it reads native ``.msl`` dumps only.
    """

    prefix: str
    title: str
    msl_reason: str

    def code(self, name: str) -> str:
        return f"{self.prefix}.{name}"


@dataclass(frozen=True)
class HeapMethodSpec:
    """Everything a surface needs to know about one heap-block method.

    ``name`` is the pipeline method (REST/MCP/CLI ``method``), the runner's
    params key and the CLI collect-session mode alike. ``option_title`` and
    ``compares`` word the positional-only option refusal; ``session_label``
    is how the CLI names the collect session. ``forwards_session_allocator``
    says whether the CLI hands the session's recorded ``allocator`` to the
    producer (Scudo: ``scudo`` forces, ``auto`` detects) or leaves the
    producer's default (the session's allocator is then the method name).
    ``session_opt_outs`` names the producer's boolean switches, on by default,
    that the CLI collect session turns off with ``--no-<switch>`` (Scudo:
    ``window_refine`` and ``entropy_filter``).
    ``emitter_module`` / ``emitter_name`` name the method's own Volatility 3
    plugin emitter (Scudo: the ``scudo_block`` plugin of
    ``app.pipeline.emit_scudo``); ``None`` refuses a plugin request with
    ``plugin_message``. ``plugin_templates`` lists the emit templates such an
    emitter honours; another template is refused with ``plugin_message`` too.
    """

    name: str
    labels: MethodLabels
    option_title: str
    compares: str
    allocators: Tuple[str, ...]
    plugin_message: str
    session_label: str
    forwards_session_allocator: bool
    session_opt_outs: Tuple[str, ...]
    producer_module: str
    producer_name: str
    validator_name: str
    emitter_module: Optional[str] = None
    emitter_name: Optional[str] = None
    plugin_templates: Tuple[str, ...] = ()

    @property
    def emits_plugin(self) -> bool:
        """Whether this method has its own Volatility 3 plugin emitter."""
        return self.emitter_module is not None

    def emitter(self) -> Callable[..., Dict[str, Any]]:
        """The method's plugin emitter (imported on first use); ``None`` refuses."""
        if self.emitter_module is None or self.emitter_name is None:
            raise LookupError(f"{self.labels.title} has no plugin emitter")
        module = importlib.import_module(f"memdiver.app.{self.emitter_module}")
        return getattr(module, self.emitter_name)

    @property
    def plugin_code(self) -> str:
        """``CapabilityError.code`` of a refused Volatility 3 plugin request."""
        return self.labels.code("plugin_unsupported")

    @property
    def option_code(self) -> str:
        """``CapabilityError.code`` of a refused positional-only option."""
        return self.labels.code("unsupported_option")

    @property
    def wrong_allocator_code(self) -> str:
        """``CapabilityError.code`` of an allocator this method cannot reduce."""
        return self.labels.code("wrong_allocator")

    @property
    def source(self) -> str:
        """``source`` the producer stamps into ``candidates.json``."""
        return f"search-reduce:{self.labels.prefix}"

    def default_params(self) -> Dict[str, Any]:
        """The runner params of this method when a surface names no allocator."""
        return {"allocator": DEFAULT_HEAP_ALLOCATOR}

    def module(self) -> ModuleType:
        """The producer module (imported on first use)."""
        return importlib.import_module(f"memdiver.app.{self.producer_module}")

    def producer(self) -> Callable[..., Dict[str, Any]]:
        """The method's ``search_reduce_*`` producer."""
        return getattr(self.module(), self.producer_name)

    def validate_dumps(self, dump_paths: Sequence[str], reference_path: str,
                       key_sizes: Sequence[int], mixed_ok: bool = False) -> Any:
        """The producer's checks that need no heap read (``validate_*_dumps``)."""
        validator = getattr(self.module(), self.validator_name)
        return validator(dump_paths, reference_path, key_sizes, mixed_ok)


_SCUDO = HeapMethodSpec(
    name="scudo",
    labels=MethodLabels(
        prefix="scudo", title="the Scudo method",
        msl_reason="the Scudo scan needs their region table and VAS map"),
    option_title="the Android Scudo method",
    compares="whole heap chunks",
    allocators=SCUDO_ALLOCATOR_CHOICES,
    plugin_message=(
        "Volatility 3 plugin generation is supported with the Android Scudo method, "
        "on template \"auto\" only: the plugin finds the key by its Scudo block "
        "header and its offset in the block. Use pipeline run --method scudo --emit, "
        "or emit-plugin-scudo on a finished run. The variance-anchor and proven "
        "templates, and a collect session as --state, are not supported: they need "
        "the per-byte variance around a hit, and this method compares whole heap "
        "blocks across runs instead of byte positions."),
    session_label="Scudo",
    forwards_session_allocator=True,
    session_opt_outs=("window_refine", "entropy_filter"),
    producer_module="tools_pipeline_android",
    producer_name="search_reduce_android",
    validator_name="validate_scudo_dumps",
    emitter_module="pipeline.emit_scudo",
    emitter_name="emit_scudo_from_run",
    plugin_templates=("auto",),
)

_WINDOWS_HEAP = HeapMethodSpec(
    name="windows_heap",
    labels=MethodLabels(
        prefix="winheap", title="the Windows heap method",
        msl_reason="the heap parsers need their region table, VAS map and module list"),
    option_title="the Windows heap method",
    compares="whole heap blocks",
    allocators=WINHEAP_ALLOCATOR_CHOICES,
    plugin_message=(
        "Volatility 3 plugin generation is not supported yet with the Windows heap "
        "method. A plugin is built from the per-byte variance around a hit, and this "
        "method compares whole heap blocks across processes instead of byte "
        "positions, so that data is not available."),
    session_label="Windows heap",
    forwards_session_allocator=False,
    session_opt_outs=(),
    producer_module="tools_pipeline_windows",
    producer_name="search_reduce_windows_heap",
    validator_name="validate_windows_heap_dumps",
)

_GO_HEAP = HeapMethodSpec(
    name="go_heap",
    labels=MethodLabels(
        prefix="goheap", title="the Go heap method",
        msl_reason="the Go heap parser needs their region table and VAS map"),
    option_title="the Go heap method",
    # Go slots DO carry a per-byte variance (span pairing is a true
    # correspondence), but only inside a slab of paired slots, never along the
    # reference's address space the positional options and the plugin read.
    compares="Go heap slots paired by span",
    allocators=GOHEAP_ALLOCATOR_CHOICES,
    plugin_message=(
        "Volatility 3 plugin generation is not supported yet with the Go heap "
        "method. A plugin is built from the per-byte variance around a hit along the "
        "reference's address space, and this method compares Go heap slots paired "
        "across processes instead, so that data is not available."),
    session_label="Go heap",
    forwards_session_allocator=False,
    session_opt_outs=(),
    producer_module="goheap_reduce",
    producer_name="search_reduce_go_heap",
    validator_name="validate_go_heap_dumps",
)

_BY_NAME: Dict[str, HeapMethodSpec] = {
    spec.name: spec for spec in (_SCUDO, _WINDOWS_HEAP, _GO_HEAP)}

#: The heap methods in :data:`~memdiver.app.vocabulary.HEAP_METHOD_NAMES` order
#: (a name without a spec fails here, at import).
HEAP_METHODS: Tuple[HeapMethodSpec, ...] = tuple(_BY_NAME[name] for name in HEAP_METHOD_NAMES)


def find_heap_method(name: Optional[str]) -> Optional[HeapMethodSpec]:
    """The spec of heap method *name*, ``None`` for any other name."""
    return _BY_NAME.get(name) if name is not None else None


def heap_method_spec(name: str) -> HeapMethodSpec:
    """The spec of heap method *name*; :class:`KeyError` for any other name."""
    return _BY_NAME[name]
