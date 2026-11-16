"""``--dump-packets DIR`` / ``--dump-pcap FILE``: shared plumbing (not a plugin itself).

``linux.wireguard``, ``memdiver.wireguard_go`` and ``memdiver.ssh`` collect the packets whose
authentication tag VERIFIED under a key they report as proven (``secrets.residue_proof``
packet records) and hand them to ``secrets.packet_export``:

* ``--dump-packets DIR`` -- ``<n>.bin`` (plaintext), ``<n>.wire.bin`` (wire form, when known) and
  ``packets.json`` (``packet_export.write_raw_and_index``);
* ``--dump-pcap FILE`` -- an opt-in pcapng of the same packets (``packet_export.write_pcapng``).

Both options default off; without them a plugin's rows and exports are unchanged. With one,
the plugin adds one row per option (status ``written`` / ``refused``, path, packet count,
reason). Nothing is ever overwritten (an existing export is refused, never replaced) and a
write error becomes a refusal row, not a traceback. Every packet timestamp in the export is
SYNTHETIC; no pcap is ever read, and an export is never a verification input. Key bytes never
reach an export file: keys are named by ``sha256(key)[:8]``.

Time helpers: :func:`kernel_clock` reads ``tk_core.timekeeper.offs_real`` / ``offs_boot``
(``CLOCK_REALTIME = CLOCK_BOOTTIME + offs_real - offs_boot``) so that a boot-clock value
(kernel ``noise_keypair`` birthdate, OpenSSH ``monotime()``) gets a wall time;
``tk_core``'s own "now" is a stale lower bound of the acquisition time and is never used as
a packet time.

Plugins mix in :class:`PacketDumpMixin` (class-level defaults, one kernel-clock read per run,
one write of the requested exports, the result rows).

Module-level imports: standard library, ``volatility3`` and siblings (``vol3plugins`` rule).
"""
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions
from volatility3.framework.configuration import requirements

from .secrets import packet_export

DUMP_PACKETS = "dump_packets"
DUMP_PCAP = "dump_pcap"
STATEMENT = ("synthetic framing and timestamps; no pcap is ever read; an export is never a "
             "verification input")
BOOT_CONVERSION = "boottime + tk_core.timekeeper.offs_real - offs_boot"
MONOTONIC_CONVERSION = "monotonic + tk_core.timekeeper.offs_real"
_WRITE_ERRORS = (OSError, ValueError, TypeError, KeyError)


def _write_raw(records, path, meta, entries):
    """``(result, packets, reason if written)`` of ``--dump-packets``."""
    result = packet_export.write_raw_and_index(records, path, meta, entries)
    return result, result.get("packets", 0), STATEMENT


def _write_pcap(records, path, meta, entries):
    """``(result, packets, reason if written)`` of ``--dump-pcap``."""
    result = packet_export.write_pcapng(records, path, meta, entries)
    reason = "%d pcapng block(s) incl. %d synthetic SSH banner(s), %d skipped; %s" % (
        result.get("blocks", 0), result.get("synthetic_banners", 0), result.get("skipped", 0),
        STATEMENT)
    return result, result.get("entries", 0), reason


#: ``(config name, option flag, row kind, writer)`` per export, in row order.
EXPORTS = ((DUMP_PACKETS, "--dump-packets", "packet-export", _write_raw),
           (DUMP_PCAP, "--dump-pcap", "pcap-export", _write_pcap))


def export_requirements() -> List[Any]:
    """The two optional, default-off options (string paths)."""
    return [
        requirements.StringRequirement(
            name=DUMP_PACKETS, optional=True,
            description="Write every packet whose tag verified under a proven key to this "
                        "directory (<n>.bin, <n>.wire.bin, packets.json; synthetic "
                        "timestamps; never overwrites)"),
        requirements.StringRequirement(
            name=DUMP_PCAP, optional=True,
            description="Also write those packets as pcapng to this file (synthetic "
                        "framing and timestamps; never overwrites)"),
    ]


def requested(config: Any) -> bool:
    """Whether either option is set (the collection runs only then)."""
    return any(config.get(spec[0]) for spec in EXPORTS)


def _shared_entries(records: List[Dict[str, Any]], meta: Dict[str, Any]) -> Any:
    """``export_entries`` once for every writer, or ``None`` when it fails (each writer then
    recomputes it and reports the error as its own refusal, as without sharing)."""
    try:
        return packet_export.export_entries(records, meta)
    except _WRITE_ERRORS:
        return None


def write(config: Any, records: List[Dict[str, Any]], meta: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run the requested exports; one summary per set option, in option order:
    ``{"option", "kind", "status", "path", "packets", "reason"}``. Never raises for a
    refusal or a write error (``packet_export`` reports them)."""
    chosen = [(spec, config.get(spec[0])) for spec in EXPORTS if config.get(spec[0])]
    entries = _shared_entries(records, meta) if chosen else None
    summaries = []
    for (_name, flag, kind, writer), path in chosen:
        try:
            result, packets, reason = writer(records, path, meta, entries)
        except _WRITE_ERRORS as error:  # never a traceback
            result = {"status": "refused", "reason": "export failed: %s" % error}
            packets = reason = None
        written = result.get("status") == "written"
        summaries.append({"option": flag, "kind": kind,
                          "status": result.get("status", "refused"), "path": path,
                          "packets": int(packets or 0) if written else 0,
                          "reason": (reason if written else result.get("reason")) or ""})
    return summaries


def refusals(config: Any, error: BaseException) -> List[Dict[str, Any]]:
    """One refusal summary per requested option for a failure while collecting records."""
    reason = "packet collection failed: %s: %s" % (type(error).__name__, error)
    return [{"option": flag, "kind": kind, "status": "refused", "path": config.get(name),
             "packets": 0, "reason": reason}
            for (name, flag, kind, _writer) in EXPORTS if config.get(name)]


def detail(summary: Dict[str, Any]) -> str:
    """One Detail/Verified text for a summary row."""
    return "%s %s: %d tag-verified packet(s) -> %s; %s" % (
        summary["option"], summary["status"], summary["packets"], summary["path"],
        summary["reason"])


# --------------------------------------------------------------------------- time


#: ISO-8601 UTC of a Unix time in seconds, or ``None`` (``packet_export.utc``).
utc = packet_export.utc


def kernel_clock(vmlinux: Any) -> Optional[Dict[str, Any]]:
    """``tk_core.timekeeper`` offsets of a kernel image, or ``None`` when unreadable:
    ``{"offs_real_ns", "offs_boot_ns", "boot_epoch_utc", "source", "tk_now_wall_utc",
    "note"}``."""
    try:
        tk = vmlinux.object_from_symbol("tk_core").timekeeper
        offs_real, offs_boot = int(tk.offs_real), int(tk.offs_boot)
        base = int(tk.tkr_mono.base)
        address = int(tk.vol.offset)
    except (exceptions.SymbolError, exceptions.InvalidAddressException, AttributeError,
            ValueError, TypeError):
        return None
    return {"offs_real_ns": offs_real, "offs_boot_ns": offs_boot,
            "boot_epoch_utc": utc((offs_real - offs_boot) / 1e9),
            "source": "tk_core.timekeeper@%#x (offs_real, offs_boot)" % address,
            "conversion": BOOT_CONVERSION,
            "tk_now_wall_utc": utc((base + offs_real) / 1e9),
            "note": "tk_now is tk_core's last tick: a stale LOWER bound of the acquisition time "
                    "(NO_HZ idle), never a packet time"}


def boot_wall_epoch(boot_ns: Optional[int], clock: Optional[Dict[str, Any]],
                    monotonic: bool = False) -> Optional[float]:
    """Unix seconds of a CLOCK_BOOTTIME (or, *monotonic*, CLOCK_MONOTONIC) value in ns, or
    ``None`` without a kernel clock."""
    if boot_ns is None or not clock:
        return None
    offset = clock["offs_real_ns"] - (0 if monotonic else clock["offs_boot_ns"])
    return (boot_ns + offset) / 1e9


def boot_time_block(value: int, unit: str, source: str, clock: Optional[Dict[str, Any]],
                    label: str = "boottime", monotonic: bool = False) -> Dict[str, Any]:
    """A ``key_birth`` block (``packet_export``) of a boot-clock *value* (``unit`` ``ns`` or
    ``s``; CLOCK_BOOTTIME, or CLOCK_MONOTONIC with *monotonic*): its wall time through the
    kernel *clock* when the capture has one, else boot-relative only (said so)."""
    boot_ns = value if unit == "ns" else value * 1000000000
    wall = boot_wall_epoch(boot_ns, clock, monotonic)
    if wall is None:
        conversion = "none: no kernel clock in this capture (boot-relative only)"
    else:
        conversion = MONOTONIC_CONVERSION if monotonic else BOOT_CONVERSION
    return {"value": value, "unit": unit, "clock": label, "source": source,
            "wall_epoch": wall, "conversion": conversion}


# --------------------------------------------------------------------------- plugin wiring

_UNREAD = object()


class PacketDumpMixin(object):
    """The ``--dump-packets`` / ``--dump-pcap`` wiring a plugin shares. A plugin provides
    ``_export_records(results)`` and ``_packet_meta(results)`` (called only when an option is
    set), ``_dump_row(summary)`` and, for a kernel clock, ``_clock_module()``."""

    #: One summary per written/refused export (:func:`write`); none without the options.
    _dump_summaries: Sequence[Dict[str, Any]] = ()
    _kernel_clock_cache: Any = _UNREAD
    #: An exception a plugin hit while collecting records (it becomes a refusal row per option).
    _collection_error: Optional[BaseException] = None

    def _clock_module(self) -> Any:
        """The kernel module whose ``tk_core`` to read, or ``None`` (no kernel clock)."""
        return None

    def _kernel_clock(self) -> Optional[Dict[str, Any]]:
        """:func:`kernel_clock` of :meth:`_clock_module`, read once per plugin instance."""
        if self._kernel_clock_cache is _UNREAD:
            module = self._clock_module()
            self._kernel_clock_cache = None if module is None else kernel_clock(module)
        return self._kernel_clock_cache

    def _write_packet_exports(self, results: Any) -> None:
        """Write the requested exports of *results* (a no-op without the options)."""
        if not requested(self.config):
            return
        if self._collection_error is not None:
            self._dump_summaries = refusals(self.config, self._collection_error)
            return
        try:
            records, meta = self._export_records(results), self._packet_meta(results)
        except Exception as error:  # a collector failure is a refusal row, not a traceback
            self._dump_summaries = refusals(self.config, error)
            return
        self._dump_summaries = write(self.config, records, meta)

    def _dump_rows(self) -> Iterator[Tuple[int, Tuple]]:
        """The export result rows, after the plugin's own rows."""
        for summary in self._dump_summaries:
            yield 0, self._dump_row(summary)
