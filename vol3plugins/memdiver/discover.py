"""``memdiver.discover.Discover``: the blind run -- keys PROVEN from memory alone, no ground truth.

Usage::

    vol -p <vol3plugins> -f image.lime -s <isf dir> memdiver.discover --comm dropbear --residue
    vol -p <vol3plugins> -f image.lime -s <isf dir> memdiver.discover --pid 11642 11653 11664
    vol -p <vol3plugins> -f a.msl memdiver.discover --peer b.msl c.msl
    vol -p <vol3plugins> -f image.lime -s <isf dir> memdiver.discover --comm dropbear \\
        --residue --synthesize-dir ./plugins

The Volatility front end of MemDiver's ``analysis.discover``
(:func:`memdiver.app.tools_discover.discover_keys_result`, the call behind
``memdiver vol3 discover``): the sibling differential of the selected group (image) or of
the slices (``.msl``), candidate windows from the ranked regions plus block K's key scan,
each window checked by a memory-only oracle against the memory of the member it came from
(derived-state chains; ``--residue`` adds the packet-residue oracle).

Rows (one table, ``Row`` says which kind):

* ``key``: one per proven key of a member: ``Group``, ``PID``, ``COMM``, ``VA``, ``Length``,
  ``Label`` (the role, ``<chain>@r<rank>+<offset>/<length>``), ``Proven``, ``Oracle`` (the
  proving chain and its detail), ``Rank``, ``Source`` (``differential`` / ``keyscan``) and
  ``Detail`` (key kind + ``key_id``, a sha256 prefix). An AES schedule led by a proven key
  is that key, not a row of its own. Key bytes are never printed.
* ``verdict``: one per group: ``Status`` ``recovered`` / ``none_proven`` / ``inconclusive``
  and the producer's reason.
* ``plugin``: ``--synthesize-dir DIR`` writes the plugin synthesized from the proven keys
  (every member but the held-out one learns; ``--hold-out MEMBER`` -- a PID, or for .msl
  peers the 0-based dump index or the dump's PID; default the last member -- proves it)
  into DIR, never overwriting; the row reports the file and whether it proved.
* ``refused``: a named reason, never a traceback: ``memdiver_not_installed``,
  ``no_selection``, ``no_kernel``, ``image_not_a_file``, ``too_few_dumps``,
  ``peer_not_found``, ``peer_needs_msl``, ``output_exists``, ``synthesize_needs_one_group``,
  or a MemDiver refusal code (``discover.*``, ``sibling_diff.*``).

Selection: ``--comm`` (several names after ONE ``--comm``: one discovery each), ``--pid``
(the members as given) or ``--group N`` -- the selection of ``memdiver.sibling_diff``.
On a ``.msl`` slice the members are the slice and its peers (dump mode): ``--peer b.msl
c.msl`` -- several paths after ONE ``--peer`` (Volatility keeps only the last of a REPEATED
list option).

**Needs MemDiver** (``pip install memdiver``), imported only inside ``run()``. The image
path and the ISF are taken from this Volatility run, as ``memdiver.sibling_diff`` does.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only.
"""
import logging
import os
import shutil
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import process_scope
from .sibling_diff import Refusal, image_location, isf_location, selections

vollog = logging.getLogger(__name__)

PLUGIN = "memdiver.discover"
MEMDIVER_MISSING = "memdiver_not_installed"
DEFAULT_SYNTH_NAME = "memdiver_discovered"
#: The temporary directory ``synthesize_vol3_plugin`` emits into without a case.
SYNTH_TEMP_PREFIX = "memdiver_vol3_synth_"
COLUMNS = [("Row", str), ("Status", str), ("Group", str), ("PID", int), ("COMM", str),
           ("VA", format_hints.Hex), ("Length", int), ("Label", str), ("Proven", bool),
           ("Oracle", str), ("Rank", str), ("Source", str), ("Detail", str)]


# --- rows (pure, unit-tested without an image) ----------------------------------------------

def refusal_row(code: str, detail: str, group: str = "-") -> Tuple:
    return ("refused", code, group, 0, "-", format_hints.Hex(0), 0, "-", False, "-", "-", "-",
            detail)


def _group_label(payload: Dict[str, Any]) -> str:
    diff = payload.get("differential") or {}
    if diff.get("mode") == "dumps":
        return "dumps"
    group = diff.get("group") or {}
    name = (diff.get("selector") or {}).get("comm") or "group"
    return "%s:%s" % (name, group.get("index", "?"))


def _oracle_text(row: Dict[str, Any]) -> str:
    detail = str(row.get("detail") or "").replace("\n", " ")
    return "%s: %s" % (row.get("chain", "?"), detail) if detail else str(row.get("chain", "?"))


def key_rows(payload: Dict[str, Any]) -> List[Tuple]:
    """One row per distinct proven key of every member (schedules folded into their key)."""
    group, rows = _group_label(payload), []
    for member in payload.get("members", []):
        pid = member.get("process_pid")
        pid = int(member["pid"] if pid is None else pid)
        for key in member.get("proven", []):
            if key.get("schedule_of") is not None:
                continue
            rank = key.get("rank")
            rows.append(("key", "proven", group, pid, member.get("comm") or "-",
                         format_hints.Hex(int(key["va"])), int(key["length"]),
                         str(key.get("role", "-")), True, _oracle_text(key),
                         "-" if rank is None else str(rank),
                         "+".join(key.get("sources") or []) or "-",
                         "%s key_id=%s" % (key.get("key_kind", "key"), key.get("key_id", "?"))))
    return rows


def verdict_row(payload: Dict[str, Any]) -> Tuple:
    members = payload.get("members", [])
    keys = sum(1 for m in members for k in m.get("proven", []) if k.get("schedule_of") is None)
    chains = ",".join((payload.get("oracle") or {}).get("chains") or []) or "-"
    detail = "%s; %d key(s) in %d member(s), %d slot(s)" % (
        payload.get("verdict_reason", ""), keys, len(members), len(payload.get("key_slots", [])))
    verdict = str(payload.get("verdict", "?"))
    return ("verdict", verdict, _group_label(payload), 0, "-", format_hints.Hex(0), 0, "-",
            verdict == "recovered", chains, "-", "+".join(payload.get("sources") or []) or "-",
            detail)


def plugin_row(group: str, status: str, path: str, proven: bool, detail: str) -> Tuple:
    return ("plugin", status, group, 0, "-", format_hints.Hex(0), 0, path, proven, "-", "-",
            "synthesis", detail)


def payload_rows(payload: Dict[str, Any]) -> List[Tuple]:
    return key_rows(payload) + [verdict_row(payload)]


# --- --synthesize-dir ---------------------------------------------------------------------

def synth_target(directory: str, name: str) -> str:
    return os.path.join(os.path.abspath(directory), "%s.py" % name)


def _copy_new(source: str, target: str) -> None:
    """Copy *source* to *target*; ``open(..., "xb")`` makes an existing target an error."""
    with open(source, "rb") as src, open(target, "xb") as dst:
        shutil.copyfileobj(src, dst)


def _drop_temp_emission(plugin_dir: Optional[str]) -> None:
    """Remove the producer's temporary emission dir (and its symbols root) once copied."""
    if plugin_dir and os.path.basename(plugin_dir).startswith(SYNTH_TEMP_PREFIX):
        shutil.rmtree(plugin_dir, ignore_errors=True)
        shutil.rmtree(plugin_dir + "_symbols", ignore_errors=True)


def synthesis_row(payload: Dict[str, Any], directory: str, name: str) -> Tuple:
    """Copy the synthesized plugin into *directory* and report it (or the refusal)."""
    group, synthesis = _group_label(payload), payload.get("synthesis") or {}
    if synthesis.get("status") != "done":
        return plugin_row(group, str(synthesis.get("code") or "not_synthesized"), "-", False,
                          str(synthesis.get("reason") or "no synthesis result"))
    result = synthesis.get("result") or {}
    plugin_dir = result.get("plugin_dir")
    target = synth_target(directory, name)
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        _copy_new(os.path.join(plugin_dir or "", "%s.py" % name), target)
    except FileExistsError:
        return refusal_row("output_exists", "never overwrites: %s" % target, group)
    except (OSError, TypeError) as err:
        return refusal_row("synthesis_copy_failed", "%s: %s" % (target, err), group)
    _drop_temp_emission(plugin_dir)
    labels = ",".join(e.get("label", "?") for e in synthesis.get("labels") or []) or "-"
    detail = "labels %s; learners %s; held out %s; held_out_proven %s" % (
        labels, synthesis.get("learners"), synthesis.get("held_out"),
        result.get("held_out_proven"))
    if synthesis.get("pairing"):                    # rank / pointer_path (producer field)
        detail += "; pairing %s" % synthesis["pairing"]
    return plugin_row(group, "written", target, bool(result.get("proven")), detail)


# --- the Volatility side --------------------------------------------------------------------

class Discover(interfaces.plugins.PluginInterface):
    """Proves keys from memory alone over a sibling group / N slices (needs MemDiver)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements("Member process IDs (one sibling group)") + [
            process_scope.comm_requirement(
                "Process names (task comm, exact match): one discovery per name; several "
                "follow ONE --comm"),
            requirements.IntRequirement(
                name="group", optional=True,
                description="Index of the sibling group when the selection has several"),
            requirements.BooleanRequirement(
                name="include_parent", optional=True, default=False,
                description="Also compare the listener / intermediate processes"),
            requirements.ListRequirement(
                name="peer", element_type=str, optional=True,
                description="Peer .msl slices of the -f slice (dump mode, >= 1 peer)"),
            requirements.BooleanRequirement(
                name="residue", optional=True, default=False,
                description="Also use the packet-residue oracle (default: as suggested)"),
            requirements.IntRequirement(
                name="top", optional=True,
                description="Ranked regions swept (default: MemDiver's, 1000)"),
            requirements.IntRequirement(
                name="budget", optional=True,
                description="Seconds per member (default: MemDiver's, 120; <= 0 unlimited)"),
            requirements.StringRequirement(
                name="synthesize_dir", optional=True,
                description="Directory: write the plugin synthesized from the proven keys"),
            requirements.StringRequirement(
                name="synth_name", optional=True, default=DEFAULT_SYNTH_NAME,
                description="Name of the synthesized plugin (default %s)" % DEFAULT_SYNTH_NAME),
            requirements.IntRequirement(
                name="hold_out", optional=True,
                description="Member that proves the plugin without teaching it: a process PID "
                            "(image), or the 0-based dump index / the dump's PID (.msl peers)"),
        ]

    # -- inputs

    def _is_msl(self) -> bool:
        base = process_scope.base_layer(self.context, self.config)
        return bool(self.context.layers[base].metadata.get("msl"))

    def _image_source(self) -> Tuple[str, Optional[str]]:
        if process_scope.kernel_module(self.context, self.config) is None:
            raise Refusal("no_kernel", "needs a Linux image with symbols (-f image.lime and "
                                       "-s <ISF dir>) or a .msl slice with --peer")
        kernel = self.config["kernel"]
        image = image_location(self.context, self.context.modules[kernel].layer_name)
        if not image or not os.path.isfile(image):
            raise Refusal("image_not_a_file", "MemDiver opens the image by path; the lowest "
                                              "layer is not a local file: %r" % image)
        return image, isf_location(self.context, kernel)

    def _dump_paths(self) -> List[str]:
        base = process_scope.base_layer(self.context, self.config)
        first = image_location(self.context, base)
        if not first or not os.path.isfile(first):
            raise Refusal("image_not_a_file", "the -f slice is not a local file: %r" % first)
        peers = [os.path.abspath(p) for p in self.config.get("peer", None) or []]
        if not peers:
            raise Refusal("too_few_dumps", "a differential needs >= 2 slices: --peer b.msl ...")
        missing = [p for p in peers if not os.path.isfile(p)]
        if missing:
            raise Refusal("peer_not_found", "no such file: %s" % ", ".join(missing))
        return [os.path.abspath(first)] + peers

    def _common_kwargs(self) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {}
        if self.config.get("residue"):
            kwargs["residue"] = True
        for option, name in (("top", "top"), ("budget", "budget_s"), ("hold_out", "hold_out")):
            if self.config.get(option, None) is not None:
                kwargs[name] = self.config[option]
        if self.config.get("synthesize_dir", None):
            kwargs.update(synthesize=True, synth_name=self._synth_name())
        return kwargs

    def _synth_name(self) -> str:
        return self.config.get("synth_name", None) or DEFAULT_SYNTH_NAME

    def _calls(self) -> List[Dict[str, Any]]:
        """The producer calls: N slices (dump mode) or one per selected image group."""
        common = self._common_kwargs()
        if self._is_msl():
            return [dict(common, dump_paths=self._dump_paths())]
        if self.config.get("peer", None):
            raise Refusal("peer_needs_msl", "--peer pairs .msl slices; on a full image select "
                                            "the group with --comm / --pid / --group")
        pids = self.config.get("pid", None)
        comms = self.config.get("comm", None)
        group = self.config.get("group", None)
        if not pids and not comms and group is None:
            raise Refusal("no_selection", "select the sibling group: --comm NAME, --pid PID "
                                          "PID ... or --group N")
        image, isf = self._image_source()
        if isf:
            common.setdefault("synth_options", {"symbol_dirs": [os.path.dirname(isf)]})
        return [dict(common, image_path=image, isf=isf, include_parent=bool(
            self.config.get("include_parent")), **selection)
            for selection in selections(comms, pids, group)]

    def _check_synthesis(self, calls: List[Dict[str, Any]]) -> None:
        directory = self.config.get("synthesize_dir", None)
        if not directory:
            return
        if len(calls) != 1:
            raise Refusal("synthesize_needs_one_group", "--synthesize-dir takes one group; "
                                                        "%d selected" % len(calls))
        target = synth_target(directory, self._synth_name())
        if os.path.lexists(target):
            raise Refusal("output_exists", "never overwrites: %s" % target)

    # -- run

    def _rows(self) -> List[Tuple]:
        try:
            from memdiver.app.tools_discover import discover_keys_result
            from memdiver.core.service_errors import CapabilityError
        except ImportError as err:
            raise Refusal(MEMDIVER_MISSING, "MemDiver is not installed (%s): pip install "
                                            "memdiver" % err)
        calls = self._calls()
        self._check_synthesis(calls)
        rows: List[Tuple] = []
        for call in calls:
            try:
                payload = discover_keys_result(on_progress=_log_progress, **call).payload
            except CapabilityError as err:
                rows.append(refusal_row(getattr(err, "code", None) or "capability_error",
                                        str(err), call.get("comm") or "-"))
                continue
            rows += payload_rows(payload)
            if call.get("synthesize"):
                rows.append(synthesis_row(payload, self.config["synthesize_dir"],
                                          self._synth_name()))
        return rows

    def run(self):
        try:
            rows = self._rows()
        except Refusal as refusal:
            rows = [refusal_row(refusal.code, refusal.detail)]
        for row in rows:
            if row[0] == "refused":
                vollog.error("%s refused (%s): %s", PLUGIN, row[1], row[-1])
        return renderers.TreeGrid(COLUMNS, ((0, row) for row in rows))


def _log_progress(fraction: float, message: str) -> None:
    vollog.info("%s: %3.0f%% %s", PLUGIN, 100.0 * fraction, message)
