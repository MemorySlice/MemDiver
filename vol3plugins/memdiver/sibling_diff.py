"""``memdiver.sibling_diff.SiblingDiff`` compares processes in one image.

Usage::

    vol -p <vol3plugins> -f image.lime memdiver.sibling_diff.SiblingDiff --comm dropbear
    vol -p <vol3plugins> -f image.lime memdiver.sibling_diff.SiblingDiff --comm dropbear sshd
    vol -p <vol3plugins> -f image.lime memdiver.sibling_diff.SiblingDiff --pid 11970 12011 12056
    vol -p <vol3plugins> -f image.lime memdiver.sibling_diff.SiblingDiff --comm sshd --group 1 --export-msl ./members

The plugin creates a view for each selected member and calls the MemDiver
sibling analysis. It aligns the members by module-relative coordinates by
default and uses pointer propagation. The default frame selection is
private relative to the group. Use ``--frames all`` to include shared frames
or ``--align-by`` to select a different alignment.

Read each row as evidence for one member of one candidate region. The
row gives its rank, virtual address, length, byte classes, and score.
It also records the alignment regime, any pointer path, and the candidate
class, such as ``session_secret_candidate`` or ``group_tier``.
A high rank identifies a candidate for verification. The long-term pass
reports invariant high-entropy regions as ``per_process_long_term`` with
ranks such as ``L1``.

Put several names after one ``--comm`` to run the analysis once per name.
Use ``--pid`` for an explicit group, or ``--group`` to select an indexed
group. Use ``--include-parent`` to include listeners or intermediates.
Use ``--export-msl`` to write one capture per member without overwriting
an existing output.

The plugin needs MemDiver for alignment and ranking. It reports a
refusal row if the dependency is missing or the selection cannot be
analysed. Use ``memdiver.page_sharing.PageSharing`` to examine frame sharing
without the MemDiver analysis dependency.

This module imports the standard library, Volatility 3, and sibling
modules at load time. The plugin imports MemDiver inside ``run()``.
"""
import logging
import os
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import process_scope

vollog = logging.getLogger(__name__)

DEFAULT_TOP = 20
FRAMES_CHOICES = ["private", "all"]
ALIGN_BY_CHOICES = ["auto", "virtual_address", "module_relative"]
PLUGIN = "memdiver.sibling_diff"

COLUMNS = [("Rank", str), ("Group", str), ("Shape", str), ("PID", int), ("COMM", str),
           ("VA", format_hints.Hex), ("Length", int), ("Classes", str), ("Score", float),
           ("Regime", str), ("Path", str), ("Taxonomy", str)]
REFUSAL_COLUMNS = [("Status", str), ("Code", str), ("Detail", str)]
MEMDIVER_MISSING = "memdiver_not_installed"


class Refusal(Exception):
    """A named reason the differential was not run (one ``refused`` row)."""

    def __init__(self, code: str, detail: str) -> None:
        super(Refusal, self).__init__(detail)
        self.code = code
        self.detail = detail


# --- pure helpers (unit-tested without an image) -------------------------------------------

def file_path_of(url: Optional[str]) -> Optional[str]:
    """Local path of a ``file:`` URL (or of a plain path); ``None`` for other schemes."""
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme == "file":
        return unquote(parsed.path)
    if not parsed.scheme or len(parsed.scheme) == 1:  # a plain (or Windows drive) path
        return url
    return None


def selections(comms: Optional[List[str]], pids: Optional[List[int]],
               group: Optional[int]) -> List[Dict[str, Any]]:
    """Build the analysis requests for a Volatility selection.

    An explicit PID list yields one request. Otherwise, each distinct
    process name yields a request. A group index alone yields one request.
    Raise :class:`Refusal` when no selector was supplied.
    """
    comms = [c for c in dict.fromkeys(comms or []) if c]
    pids = list(pids or [])
    if pids:
        return [{"comm": comms[0] if len(comms) == 1 else None, "pids": pids, "group": group}]
    if comms:
        return [{"comm": c, "pids": None, "group": group} for c in comms]
    if group is not None:
        return [{"comm": None, "pids": None, "group": group}]
    raise Refusal("no_selector", "name the sibling group: --comm NAME, --pid PID PID ... "
                                 "or --group N")


def _class_counts(counts: Dict[str, int]) -> str:
    return " ".join("%s=%d" % (name, counts[name]) for name in sorted(counts)) or "-"


def _path(region: Dict[str, Any]) -> str:
    paths = [str(p.get("path")) for p in region.get("propagation") or [] if p.get("path")]
    return ";".join(dict.fromkeys(paths)) or "-"


def region_rows(payload: Dict[str, Any], region: Dict[str, Any],
                rank: str) -> Iterable[Tuple]:
    """Yield one row per member with a virtual address for this region."""
    group = payload["group"]
    comm_of = dict((m["pid"], m.get("comm") or "-") for m in payload.get("members", []))
    label = "%s:%d" % (payload["selector"].get("comm") or "group", group["index"])
    for member in region["members"]:
        if member.get("va") is None:
            continue
        yield (rank, label, str(group["shape"]), int(member["pid"]),
               comm_of.get(member["pid"], "-"), format_hints.Hex(member["va"]),
               int(region["length"]), _class_counts(region.get("class_counts") or {}),
               round(float(region.get("score", 0.0)), 4), payload["regime"]["regime"],
               _path(region), str(region.get("taxonomy", "-")))


def payload_rows(payload: Dict[str, Any]) -> Iterable[Tuple]:
    """Yield the ranked candidate rows followed by the long-term rows."""
    for region in payload.get("candidates", []):
        for row in region_rows(payload, region, str(region.get("rank", "?"))):
            yield row
    long_term = (payload.get("per_process_long_term") or {}).get("regions", [])
    for index, region in enumerate(long_term, 1):
        for row in region_rows(payload, region, "L%d" % index):
            yield row


def msl_name(member: Dict[str, Any]) -> str:
    comm = "".join(c if c.isalnum() or c in "-_." else "_" for c in member.get("comm") or "")
    return "%s.%d.msl" % (comm or "pid", int(member["pid"]))


# --- the Volatility side -------------------------------------------------------------------

def image_location(context: Any, layer_name: str) -> Optional[str]:
    """The file path of the lowest layer beneath ``layer_name`` (its ``location``)."""
    seen = set()
    while layer_name and layer_name not in seen:
        seen.add(layer_name)
        layer = context.layers[layer_name]
        deps = [d for d in getattr(layer, "dependencies", []) if d in context.layers]
        if not deps:
            return file_path_of(layer.config.get("location", None))
        layer_name = deps[0]
    return None


def isf_location(context: Any, kernel_name: Optional[str]) -> Optional[str]:
    """The file path of the kernel's ISF (``isf_url`` of its symbol table), else ``None``."""
    try:
        table = context.modules[kernel_name].symbol_table_name
        url = context.symbol_space[table].config.get("isf_url", None)
    except (KeyError, AttributeError, TypeError):
        return None
    path = file_path_of(url)
    return path if path and os.path.isfile(path) else None


class SiblingDiff(interfaces.plugins.PluginInterface):
    """Rank candidate regions across sibling processes in one memory image."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True,
                description="Member process IDs (one sibling group, taken as given)"),
            process_scope.comm_requirement(
                "Process names (task comm, exact match): one differential per name; several "
                "follow ONE --comm (--comm dropbear sshd)"),
            requirements.IntRequirement(
                name="group", optional=True,
                description="Index of the sibling group when the selection has several"),
            requirements.BooleanRequirement(
                name="include_parent", optional=True, default=False,
                description="Also compare the listener / intermediate processes"),
            requirements.ChoiceRequirement(
                name="frames", choices=FRAMES_CHOICES, optional=True, default="private",
                description="Compare only the members' private frames (default) or all"),
            requirements.IntRequirement(
                name="top", optional=True, default=DEFAULT_TOP,
                description="Candidates per pass (default %d)" % DEFAULT_TOP),
            requirements.ChoiceRequirement(
                name="align_by", choices=ALIGN_BY_CHOICES, optional=True, default="auto",
                description="Alignment (auto = module_relative for every shape)"),
            requirements.StringRequirement(
                name="export_msl", optional=True,
                description="Directory: write one .msl per member (<comm>.<pid>.msl)"),
        ]

    def _sources(self) -> Tuple[str, Optional[str]]:
        kernel_name = self.config["kernel"]
        layer_name = self.context.modules[kernel_name].layer_name
        image = image_location(self.context, layer_name)
        if not image or not os.path.isfile(image):
            raise Refusal("image_not_a_file", "MemDiver opens the image by path; this run's "
                                              "lowest layer is not a local file: %r" % image)
        return image, isf_location(self.context, kernel_name)

    def _payloads(self, produce: Any, image: str, isf: Optional[str]) -> List[Dict[str, Any]]:
        top = int(self.config.get("top") or DEFAULT_TOP)
        payloads = []
        for selection in selections(self.config.get("comm", None),
                                    self.config.get("pid", None), self.config.get("group", None)):
            result = produce(image, isf=isf, top=top,
                             include_parent=bool(self.config.get("include_parent")),
                             frames=self.config.get("frames") or "private",
                             align_by=self.config.get("align_by") or "auto", **selection)
            payload = result.payload
            vollog.info("%s: %s group %d (%s), members %s, %d candidates in %.1f s", PLUGIN,
                        selection.get("comm") or selection.get("pids"),
                        payload["group"]["index"], payload["group"]["shape"],
                        [m["pid"] for m in payload["members"]], payload["num_candidates"],
                        payload["timings"].get("total_seconds", 0.0))
            payloads.append(payload)
        return payloads

    def _export(self, payloads: List[Dict[str, Any]], extract: Any) -> None:
        directory = self.config.get("export_msl", None)
        if not directory:
            return
        for payload in payloads:
            group = [int(m["pid"]) for m in payload["members"]]
            for member in payload["members"]:
                target = os.path.join(directory, msl_name(member))
                out = extract(member["view_path"], target, share_pids=group).payload
                vollog.warning("%s: pid %d -> %s (%d bytes captured)", PLUGIN, member["pid"],
                               out["output_path"], out["captured_bytes"])

    def _analyse(self) -> List[Dict[str, Any]]:
        refusal = process_scope.non_linux_refusal(self.context, self.config)
        if refusal is not None:
            raise Refusal(*refusal)
        try:
            from memdiver.app.tools_image import image_extract_process_result
            from memdiver.app.tools_sibling_diff import sibling_diff_result
            from memdiver.core.service_errors import CapabilityError
        except ImportError as err:
            raise Refusal(MEMDIVER_MISSING, "MemDiver is not installed (%s): pip install "
                          "memdiver. Frame classes per sibling group need no MemDiver: "
                          "memdiver.page_sharing.PageSharing --comm <name> --group" % err)
        image, isf = self._sources()
        try:
            payloads = self._payloads(sibling_diff_result, image, isf)
            self._export(payloads, image_extract_process_result)
        except CapabilityError as err:
            raise Refusal(getattr(err, "code", None) or "capability_error", str(err))
        return payloads

    def run(self):
        try:
            payloads = self._analyse()
        except Refusal as refusal:
            vollog.error("%s refused (%s): %s", PLUGIN, refusal.code, refusal.detail)
            return renderers.TreeGrid(REFUSAL_COLUMNS,
                                      iter([(0, ("refused", refusal.code, refusal.detail))]))
        return renderers.TreeGrid(
            COLUMNS, ((0, row) for payload in payloads for row in payload_rows(payload)))
