"""Apply REST and MCP limits to plugin execution and synthesis requests.

Execution and referee runs have timeout limits. Synthesis caps the
capture count and estimated full-image verification time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional, Sequence

from typing_extensions import TypedDict

from memdiver.core.service_errors import CapabilityError, ErrorCategory

#: Longest ``vol3_exec`` run a server request may ask for, in seconds.
MAX_EXEC_TIMEOUT_S = 900
#: Most dumps one synthesize request may name.
SYNTH_MAX_DUMPS = 16
#: Most additional process views a synthesis request can verify.
SYNTH_MAX_FIELD_VIEWS = 4
#: Worst-case wall time of a synthesize request's full-image ``vol`` attempts.
SYNTH_VOL_BUDGET_S = 3600


def _refuse(message: str, code: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT, code=code)


def check_exec_timeout(timeout_s: float) -> None:
    """Refuse a ``timeout_s`` outside ``1..MAX_EXEC_TIMEOUT_S``."""
    if not 1 <= timeout_s <= MAX_EXEC_TIMEOUT_S:
        raise _refuse(f"timeout_s must be between 1 and {MAX_EXEC_TIMEOUT_S} seconds "
                      "on this surface (use the CLI for longer runs)", "vol3.exec.timeout_range")


#: Most captures one ``vol3.referee`` request may score (each is a full ``vol`` run per tree).
REFEREE_MAX_CAPTURES = 4


def check_referee_request(spec: object, timeout_s: float) -> None:
    """Refuse a referee request a server must not honour.

    ``timeout_s`` is bounded like ``vol3.exec``; ``spec`` may be ``None``, a column-spec
    dict or a BUILT-IN plugin name -- never a file path, which would make the server read
    an arbitrary file (and, as text, name any file on its disk). A spec dict's
    ``plugin_args`` pass :func:`check_referee_plugin_args`; ``corpus`` is confined by the
    read sandbox (``core.path_sandbox.READ_PATH_KEYS``) on both surfaces.
    """
    from memdiver.engine.vol3_referee import lookup_builtin_spec

    check_exec_timeout(timeout_s)
    if spec is not None and not isinstance(spec, dict) and lookup_builtin_spec(str(spec)) is None:
        raise _refuse("spec must be a column-spec object or a built-in plugin name on this "
                      "surface (use the CLI for a spec file)", "vol3.referee.spec_file")
    if isinstance(spec, dict):
        check_referee_plugin_args(spec.get("plugin_args"))


#: Value-free plugin flags a server caller's spec may pass (those the built-in specs use).
REFEREE_VALUE_FREE_FLAGS = frozenset({"--verbose", "--patched-code"})
#: Flags a server caller's spec may pass only with ``@gt:`` values (read from the sidecar).
REFEREE_GT_VALUE_FLAGS = frozenset({"--pid"})


def check_referee_plugin_args(plugin_args: object) -> None:
    """Check referee plugin options against the accepted flags.

    Allow flags without values from the configured set. The
    ground-truth value flags require one or more sidecar references.
    Raise a capability error if an argument is unsupported.
    """
    from memdiver.engine.vol3_referee import GT_ARG_PREFIX

    if not plugin_args:
        return
    args = list(plugin_args) if isinstance(plugin_args, (list, tuple)) else None
    refused = _refused_plugin_args(args, GT_ARG_PREFIX) if args is not None else [plugin_args]
    if refused:
        allowed = sorted(REFEREE_VALUE_FREE_FLAGS) + [f"{f} @gt:<path>" for f in
                                                      sorted(REFEREE_GT_VALUE_FLAGS)]
        raise _refuse(f"spec plugin_args {refused!r} are not accepted on this surface; allowed: "
                      f"{allowed} (use the CLI for other arguments)", "vol3.referee.plugin_args")


def _refused_plugin_args(args: list, gt_prefix: str) -> list:
    refused, index = [], 0
    while index < len(args):
        arg = args[index] if isinstance(args[index], str) else repr(args[index])
        index += 1
        if arg in REFEREE_VALUE_FREE_FLAGS:
            continue
        values = 0
        while (arg in REFEREE_GT_VALUE_FLAGS and index < len(args) and isinstance(args[index], str)
               and args[index].startswith(gt_prefix)):
            index, values = index + 1, values + 1
        if not values:
            refused.append(arg)
    return refused


def check_synth_request(dump_paths: Sequence[str], full_image: Optional[str],
                        full_image_sample: Optional[str]) -> None:
    """Refuse more than :data:`SYNTH_MAX_DUMPS` dumps, or a full-image run over budget.

    A full-image verification tries each dump's (key, sample), plus the image's
    own sample, each bounded by ``VOL3_SUBPROC_TIMEOUT_S``; the worst case
    must fit :data:`SYNTH_VOL_BUDGET_S`.
    """
    from memdiver.app.tools_pipeline import VOL3_SUBPROC_TIMEOUT_S

    if len(dump_paths) > SYNTH_MAX_DUMPS:
        raise _refuse(f"{len(dump_paths)} dumps; at most {SYNTH_MAX_DUMPS} per request on "
                      "this surface", "synth.vol3_plugin.too_many_dumps")
    if not full_image:
        return
    attempts = len(dump_paths) + (1 if full_image_sample else 0)
    worst = attempts * VOL3_SUBPROC_TIMEOUT_S
    if worst > SYNTH_VOL_BUDGET_S:
        raise _refuse(f"full-image verification could run {attempts} vol attempts x "
                      f"{VOL3_SUBPROC_TIMEOUT_S} s = {worst} s, over the {SYNTH_VOL_BUDGET_S} s "
                      "budget of this surface; pass fewer dumps or use the CLI",
                      "synth.vol3_plugin.vol_budget")


class FieldProofTarget(TypedDict):
    """A process-view descriptor and a sample for its oracle."""

    view_path: str
    sample_path: str


class NegativeProofTarget(TypedDict):
    """A separate capture used to check for false positives."""

    dump_path: str


def synth_verification_targets(
    *,
    field_views: Sequence[FieldProofTarget],
    negative_control: Optional[NegativeProofTarget],
    dump_paths: Sequence[str],
    keys: Optional[list[dict]],
    full_image: Optional[str],
    full_image_sample: Optional[str],
    admit_read: Callable[[str], Path],
) -> dict:
    """Validate and resolve the extra proof inputs using the surface's read policy.

    Check the descriptor, its image and profile, and the oracle sample.
    Record the descriptor hash so synthesis can detect changes after admission.
    """
    import hashlib

    from memdiver.app.tools_pipeline import VOL3_SUBPROC_TIMEOUT_S
    from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind
    from memdiver.core.service_errors import invalid_input, require_file

    if not field_views and negative_control is None:
        return {}
    if keys:
        raise invalid_input("Additional proof targets currently require a single-key synthesis",
                            "plugin.single_key_proof_required")
    if len(field_views) > SYNTH_MAX_FIELD_VIEWS:
        raise invalid_input(f"Select at most {SYNTH_MAX_FIELD_VIEWS} field views",
                            "plugin.too_many_field_views")
    attempts = len(field_views)
    if full_image:
        attempts += len(dump_paths) + bool(full_image_sample)
    if attempts * VOL3_SUBPROC_TIMEOUT_S > SYNTH_VOL_BUDGET_S:
        raise invalid_input("The selected field verifications exceed the job time budget",
                            "synth.vol3_plugin.vol_budget")

    def checked(path: str) -> Path:
        return require_file(str(admit_read(path)), param="target", label="verification target",
                            code="plugin.target_missing", resolve=True)

    fields = []
    seen = set()
    for entry in field_views:
        view = checked(entry["view_path"])
        try:
            digest = hashlib.sha256(view.read_bytes()).hexdigest()
            descriptor = ViewDescriptor.read(view)
            if hashlib.sha256(view.read_bytes()).hexdigest() != digest:
                raise ValueError("process view changed while it was being read")
        except (ValueError, KeyError, OSError) as error:
            raise invalid_input("Select a readable process-view descriptor", "plugin.target_view") from error
        if descriptor.view is not ViewKind.PROCESS:
            raise invalid_input("Field proof requires a profiled process view", "plugin.target_view")
        image = checked(str(descriptor.image_path(view)))
        profile = descriptor.isf_path(view)
        if profile is None:
            raise invalid_input("Field proof requires a profiled process view", "plugin.target_view")
        checked(str(profile))
        identity = (image, descriptor.pid)
        if identity in seen:
            raise invalid_input("Select distinct field processes", "plugin.target_duplicate")
        seen.add(identity)
        sample = admit_read(entry["sample_path"]).resolve()
        if not (sample.is_file() or sample.is_dir()):
            raise invalid_input("Select an existing field oracle sample", "plugin.target_missing")
        fields.append({"view_path": str(view), "sample_path": str(sample),
                       "descriptor_sha256": digest})
    control = None
    if negative_control:
        negative = checked(negative_control["dump_path"])
        if negative.suffix.lower() != ".msl" or negative in {Path(path).resolve() for path in dump_paths}:
            raise invalid_input("Select a separate Memory Slice negative control", "plugin.negative_control")
        control = {"dump_path": str(negative)}
    return {"field_views": fields, "negative_control": control}
