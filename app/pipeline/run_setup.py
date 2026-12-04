"""One run setup for ``pipeline run``, shared by every surface.

The REST ``POST /api/pipeline/run`` (``api.routers.pipeline``) and the library /
CLI / MCP ``pipeline_run`` (``app.tools_pipeline_run``) each parse their own
inputs, then hand the parsed options to :func:`prepare_pipeline_run`, which
decides the run the same way for both:

* the reduction method (``app.pipeline_method``), ``positional`` whenever an
  option only a positional run honours was set explicitly;
* the heap-block refusals (``app.heap_block_options``), applied once;
* escalation and the plugin, resolved only by ``resolve_escalate`` /
  ``resolve_emit`` (unset: on positionally, off for a heap-block method);
* the N-sweep parameters, which inherit ``key_sizes`` / ``stride`` /
  ``exhaustive`` from the brute-force parameters and ``reduce_kwargs`` from the
  run unless the N-sweep sets them itself (an N-sweep that silently swept at
  stride 1 under a stride-8 brute force was the drift this closes);
* the decryption inputs of an encrypted ``.msl`` cohort (``key_file`` /
  ``passphrase`` / ``kem_key_file``, :func:`checked_key_inputs`), admitted once:
  the method probe opens the dumps with them and the worker gets them as
  ``key_inputs`` (the task record redacts the passphrase).

:func:`checked_oracle_samples` checks the per-dump format-oracle samples the
same way for both, and :func:`heap_methods_given` finds the heap method a
request / worker params object carries.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.app.heap_block_options import (
    refuse_invalid_heap_run, resolve_emit, resolve_escalate,
)
from memdiver.app.heap_methods import HEAP_METHOD_NAMES, find_heap_method

__all__ = ["KEY_FILE_NOT_FOUND_CODE", "NSWEEP_INHERITED_FIELDS", "PreparedPipelineRun",
           "checked_key_inputs", "checked_oracle_samples", "heap_methods_given",
           "nsweep_params", "positional_only_options", "prepare_pipeline_run"]

#: A named key file (``key_file`` / ``kem_key_file``) that is not a readable file.
KEY_FILE_NOT_FOUND_CODE = "pipeline.key_file_not_found"

#: The brute-force parameters an N-sweep inherits unless it sets them itself.
NSWEEP_INHERITED_FIELDS = ("key_sizes", "stride", "exhaustive")


@dataclass(frozen=True)
class PreparedPipelineRun:
    """The decisions :func:`prepare_pipeline_run` makes for one run."""

    #: ``method_effective`` / ``method_source`` / ``method_reason``.
    method_record: Dict[str, Any]
    #: The heap-block method the run uses, ``None`` for a positional run.
    heap_method: Optional[str]
    escalate: bool
    emit: bool
    #: The N-sweep worker parameters (inheritance applied), ``None`` for none.
    nsweep: Optional[Dict[str, Any]]
    positional_options: Tuple[str, ...] = field(default=())
    #: The admitted decryption inputs (:func:`checked_key_inputs`), ``{}`` for none.
    #: Kept out of ``repr`` so a logged setup never shows the passphrase.
    key_inputs: Dict[str, str] = field(default_factory=dict, repr=False)

    def worker_fields(self) -> Dict[str, Any]:
        """The worker parameters this setup decides (``pipeline_runner.run_pipeline``).

        ``key_inputs`` only when given: the task record redacts its
        ``passphrase`` (``api.services.task_manager.SECRET_PARAM_KEYS``).
        """
        fields: Dict[str, Any] = {"escalate": self.escalate, **self.method_record}
        if self.nsweep is not None:
            fields["nsweep"] = self.nsweep
        if self.key_inputs:
            fields["key_inputs"] = dict(self.key_inputs)
        return fields


def heap_methods_given(params: Mapping[str, Any]) -> List[str]:
    """The heap methods whose params object *params* carries, registry order.

    Each heap method's params ride under its own name (``scudo`` /
    ``windows_heap`` / ``go_heap``): the REST request's fields and the runner's
    worker params alike.
    """
    return [name for name in HEAP_METHOD_NAMES if params.get(name) is not None]


def checked_oracle_samples(samples: Optional[Sequence[Optional[str]]],
                           sources: Sequence[str], oracle_kind: Optional[str],
                           oracle_sample_path: Optional[str] = None, *,
                           oracle_hint: str = "oracle_kind") -> List[Optional[str]]:
    """One oracle sample (or ``None``) per dump, ``~``-expanded; ``[]`` when not given.

    *oracle_kind* is the run's format-oracle kind (``None``: not a format
    oracle); *oracle_hint* says in the refusal how a caller names one.
    *oracle_sample_path*, when given, must be ``samples[0]``'s file. Raises
    ``CapabilityError`` (``NOT_FOUND`` for a missing sample, else ``INVALID_INPUT``).
    """
    if not samples:
        return []
    if not oracle_kind:
        raise _invalid(f"oracle_samples needs a format oracle ({oracle_hint})")
    if len(samples) != len(sources):
        raise _invalid(f"oracle_samples needs one entry per dump ({len(sources)}), "
                       f"got {len(samples)}")
    paths = [str(Path(s).expanduser()) if s else None for s in samples]
    missing = [p for p in paths if p and not Path(p).exists()]
    if missing:
        raise CapabilityError(f"oracle sample(s) not found: {', '.join(missing)}",
                              category=ErrorCategory.NOT_FOUND)
    if oracle_sample_path and paths[0] and \
            Path(oracle_sample_path).expanduser().resolve() != Path(paths[0]).resolve():
        raise _invalid("oracle_sample_path and oracle_samples[0] name different samples "
                       "for the reference dump")
    return paths


def _invalid(message: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT)


def checked_key_inputs(key_inputs: Optional[Mapping[str, Optional[str]]]) -> Dict[str, str]:
    """The given ``key_file`` / ``passphrase`` / ``kem_key_file``, key files ``~``-expanded.

    Empty values count as not given. A key file that is not a file is refused
    with ``CapabilityError`` (``NOT_FOUND``, :data:`KEY_FILE_NOT_FOUND_CODE`);
    the message names the field and the path, never a key byte or passphrase.
    """
    from memdiver.app.key_material import given_key_inputs

    given = given_key_inputs(dict(key_inputs or {}))
    for name in ("key_file", "kem_key_file"):
        if name in given:
            path = Path(str(given[name])).expanduser()
            if not path.is_file():
                raise CapabilityError(f"{name} not found: {given[name]}",
                                      category=ErrorCategory.NOT_FOUND,
                                      code=KEY_FILE_NOT_FOUND_CODE,
                                      details={"field": name})
            given[name] = str(path)
    return given


def _open_kwargs(key_inputs: Mapping[str, str]) -> Optional[Dict[str, Any]]:
    """``open_dump`` key material of the admitted *key_inputs*, ``None`` for none."""
    if not key_inputs:
        return None
    from memdiver.app.key_material import key_material_kwargs

    return key_material_kwargs(**key_inputs)


def positional_only_options(*, plugin: bool, nsweep: bool, escalate: bool,
                            region_filter: bool, reduce: bool) -> List[str]:
    """The options the caller EXPLICITLY set that only a positional run honours.

    ``"plugin"`` first, then
    :data:`~memdiver.app.heap_block_options.POSITIONAL_ONLY_OPTIONS` in order.
    """
    requested = (("plugin", plugin), ("nsweep", nsweep), ("escalate", escalate),
                 ("region_filter", region_filter), ("reduce", reduce))
    return [name for name, on in requested if on]


def nsweep_params(nsweep: Optional[Mapping[str, Any]], *, brute_force: Mapping[str, Any],
                  reduce_kwargs: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The N-sweep worker parameters: *nsweep*'s own values over the inherited ones.

    *nsweep* holds only what the caller set (``n_values`` at least); a ``None``
    value counts as unset. Unset ``key_sizes`` / ``stride`` / ``exhaustive``
    come from *brute_force*, an unset ``reduce_kwargs`` from the run's.
    """
    if nsweep is None:
        return None
    inherited: Dict[str, Any] = {"reduce_kwargs": dict(reduce_kwargs)}
    inherited.update({name: brute_force[name] for name in NSWEEP_INHERITED_FIELDS})
    inherited["key_sizes"] = list(inherited["key_sizes"])
    own = {name: value for name, value in nsweep.items() if value is not None}
    return {**inherited, **own}


def prepare_pipeline_run(
    *,
    sources: Sequence[str],
    method: Optional[str],
    positional_options: Sequence[str],
    escalate: Optional[bool],
    emit: Optional[bool],
    brute_force: Mapping[str, Any],
    reduce_kwargs: Mapping[str, Any],
    nsweep: Optional[Mapping[str, Any]],
    mixed_ok: bool,
    key_inputs: Optional[Mapping[str, Optional[str]]] = None,
    emit_template: Optional[str] = None,
) -> PreparedPipelineRun:
    """Resolve the method, refuse what it cannot run, and settle the run's options.

    *method* is the explicitly requested method (``None`` / ``"auto"`` to
    detect it); *positional_options* comes from :func:`positional_only_options`.
    *escalate* / *emit* ``None`` means unset; a plugin request in
    *positional_options* with *emit* unset is an explicit ``emit``.
    *emit_template* (``None``: ``"auto"``) decides whether a heap method's own
    emitter takes the plugin request. *key_inputs* (``key_file`` /
    ``passphrase`` / ``kem_key_file``) decrypt an encrypted ``.msl`` cohort: they
    are admitted here (:func:`checked_key_inputs`) and the ``auto`` probe opens
    the dumps with them, so it sees the real heap. Raises the shared
    ``CapabilityError`` refusals (``app.heap_block_options``).
    """
    from memdiver.app.pipeline_method import resolve_pipeline_method

    admitted = checked_key_inputs(key_inputs)
    record = resolve_pipeline_method(method, sources, positional_options=positional_options,
                                     key_material=_open_kwargs(admitted),
                                     plugin_template=emit_template)
    spec = find_heap_method(record["method_effective"])
    heap_method = spec.name if spec is not None else None
    if heap_method is not None:
        refuse_invalid_heap_run(
            heap_method, plugin="plugin" in positional_options,
            options=[o for o in positional_options if o != "plugin"],
            dump_paths=sources, key_sizes=[int(k) for k in brute_force["key_sizes"]],
            mixed_ok=mixed_ok, template=emit_template)
    heap_blocks = heap_method is not None
    if emit is None and "plugin" in positional_options:
        emit = True
    return PreparedPipelineRun(
        method_record=dict(record), heap_method=heap_method,
        escalate=resolve_escalate(escalate, heap_blocks=heap_blocks),
        emit=resolve_emit(emit, heap_blocks=heap_blocks),
        nsweep=nsweep_params(nsweep, brute_force=brute_force, reduce_kwargs=reduce_kwargs),
        positional_options=tuple(positional_options), key_inputs=admitted)
