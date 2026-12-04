"""End-of-run overview of ``memdiver.ssh.SSHKeys`` (pure: no Volatility I/O).

:func:`overview_lines` renders the human output's first part from the sessions of
:func:`ssh_view.group_sessions` (the plugin prints the title and a blank line above it):

* ``Processes`` / ``Sessions`` -- processes read, analysed and with recovered material, and
  the number of sessions;
* a session table -- ID, the processes (``openssh:10000 <-> openssh:10137``), ciphers, the
  best check (:func:`ssh_view.best_check`), unverified records and the key-log status;
* ``Material records`` -- records per kind (cipher keys, MAC keys, IVs) and how many are
  unverified;
* ``Verification`` -- the meaning of every check that occurs (:data:`ssh_view.CHECK_LEGEND`);
* ``Wireshark`` -- sessions exported to the key log, and the skipped ones grouped by reason;
  sessions with traffic keys but no K (:data:`EXPORT_KEYS_ONLY`) add a line on how to use them;
* ``Files`` -- the caller's export files in its order (omitted when there are none); an export
  that was refused or failed (:func:`refused_file`) shows ``not written (refused: <reason>)``.

Columns are left-aligned; a column is as wide as its header or widest value plus a two-space
gap. :func:`table_lines` and :func:`session_export_status` are shared with ``ssh_text``.
"""
from dataclasses import dataclass
from typing import AbstractSet, Dict, List, Optional, Sequence

from .ssh_view import (CHECK_LEGEND, CHECK_ORDER, KDF_VERDICT, MAX_LISTED_ENDPOINTS, Session,
                       best_check, check_name, is_unverified, process_name, short_cipher)

COLUMN_GAP = "  "
ITEM_INDENT = "  "
#: Label column of the ``Wireshark`` and ``Files`` lines (``Exported:`` + two spaces).
FIELD_WIDTH = 11
#: Label column of the ``Material records`` lines.
MATERIAL_LABEL_WIDTH = 17
ENDPOINT_SEPARATOR = " <-> "
TABLE_HEADER = ("ID", "Processes", "Cipher", "Best check", "Unverified", "Key log")
#: ``KeyRow.kind`` -> label of the ``Material records`` line, in display order.
MATERIAL_KINDS = (("key", "Cipher keys:"), ("mac", "MAC keys:"), ("iv", "IVs:"))
#: Heading of the check legend: it explains the labels, it is not a result.
LEGEND_TITLE = "Legend (labels in the Best check column and in --details):"
VERIFICATION_NOTES = ("Best check: the strongest check any record of the session passed.",
                      "Records can have a weaker check; --details lists each record.")
NO_SESSIONS_HINT = "try --all-regions, or --comm/--pid to target the SSH processes"
WIRESHARK_NOT_REQUESTED = ("Not requested (--export wireshark writes a key log for sessions "
                           "with a recovered K)")
#: ``ExportFile.label`` -> label of its ``Files`` line.
FILE_LABELS = {"wireshark": "Key log", "keylog": "NEWKEYS log", "json": "JSON",
               "packets": "Packets", "pcap": "PCAP", "report": "Report"}

#: Key-log status of a session (:func:`session_export_status`) ...
EXPORT_NOT_REQUESTED = "not requested"
EXPORT_INCLUDED = "included"
EXPORT_NO_COOKIE = "no cookie"
EXPORT_NO_K = "no K"
#: No endpoint has K in memory, but the session's traffic (cipher) keys were recovered (OpenSSH
#: and Dropbear clear K after the key exchange, other servers may hold no encoded K).
#: Wireshark's key log takes only K.
EXPORT_KEYS_ONLY = "keys only"
EXPORT_LEFT_OUT = "left out"
#: Check names of key rows that do not count as recovered traffic keys.
NOT_TRAFFIC_KEY_CHECKS = ("Unverified", "Rejected")
#: ... its ``Key log`` cell ...
KEY_LOG_CELLS = {EXPORT_NOT_REQUESTED: "-", EXPORT_INCLUDED: "Exported",
                 EXPORT_KEYS_ONLY: "Keys only"}
#: ... and the reason of a skipped session, in display order.
SKIP_REASONS = ((EXPORT_KEYS_ONLY, "no K in memory, traffic keys recovered"),
                (EXPORT_NO_K, "shared secret K not recovered"),
                (EXPORT_NO_COOKIE, "KEXINIT cookie not found"),
                (EXPORT_LEFT_OUT, "not exported"))
#: How to use the traffic keys of :data:`EXPORT_KEYS_ONLY` sessions (shown when there are any).
#: OpenSSH Tier B keys are Unverified, so the JSON export needs ``--export-unverified``.
KEYS_ONLY_HINT = ("Decrypt keys-only sessions with --export json --export-unverified and "
                  "memdiver ssh decrypt-pcap, or in Wireshark with memdiver ssh keyfile and "
                  "memdiver ssh lua-path")

#: ``ExportFile.path`` of an export that was not written (refused or failed).
NOT_WRITTEN_PATH = "-"
REFUSED_DETAIL = "refused: %s"
#: Longest refusal reason kept in a ``Files`` detail; a longer one is cut at a word + ``...``.
REASON_MAX = 100
ELLIPSIS = "..."


@dataclass(frozen=True)
class ExportFile(object):
    """One file the run wrote, as listed under ``Files``."""
    label: str    # "wireshark", "json", "keylog", "packets", "pcap", "report"
    path: str     # as shown to the user (already relative where possible)
    detail: str   # short, e.g. "10 SHARED_SECRET lines"


def _shortened(text: str, limit: int = REASON_MAX) -> str:
    """*text* with its whitespace collapsed, cut at a word boundary to at most *limit*
    columns (``...`` appended) when longer."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[:limit - len(ELLIPSIS)]
    cut = cut.rsplit(" ", 1)[0] if " " in cut else cut
    return cut.rstrip(" ,;:") + ELLIPSIS


def refused_file(label: str, reason: str) -> ExportFile:
    """The ``Files`` entry of an export that was not written: ``refused: <reason>`` (shortened
    to :data:`REASON_MAX`), no path."""
    return ExportFile(label, NOT_WRITTEN_PATH,
                      REFUSED_DETAIL % (_shortened(reason) or "no reason given"))


@dataclass
class SummaryInput(object):
    """Everything the overview shows: the grouped sessions plus the run's scope and exports.

    *exported_pids* are the pids whose K is in the Wireshark key log (None: no wireshark export
    requested); *no_cookie_pids* have a recovered K but no located KEXINIT cookie, so no key-log
    line; *files* are listed in their order (the caller puts the report last);
    *keylog_lines* is the number of ``SHARED_SECRET`` lines of the key log (None: taken from
    the leading number of the ``wireshark`` file's detail, when there is one)."""
    sessions: list                      # ssh_view.Session
    processes_scanned: int              # processes in scope; every one is read
    processes_analysed: int             # processes analysed (the rest hold no SSH strings)
    exported_pids: Optional[AbstractSet[int]]
    no_cookie_pids: AbstractSet[int] = frozenset()
    files: Sequence[ExportFile] = ()
    keylog_lines: Optional[int] = None


# --------------------------------------------------------------------------- shared helpers

def counted(number: int, singular: str, plural: str = "") -> str:
    """``1 session`` / ``12 sessions`` (*plural* defaults to *singular* + ``s``)."""
    return "%d %s" % (number, singular if number == 1 else plural or singular + "s")


def table_lines(header: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    """*header* and *rows* left-aligned in columns as wide as their widest cell plus
    :data:`COLUMN_GAP` (no trailing spaces)."""
    widths = [max(len(str(cell)) for cell in column) for column in zip(header, *rows)]
    return [COLUMN_GAP.join(str(cell).ljust(width) for cell, width in zip(line, widths)).rstrip()
            for line in [header] + list(rows)]


def has_recovered_k(endpoint) -> bool:
    """True when one of the endpoint's rows is proven by the KDF (K was recovered)."""
    return any(row.proven == KDF_VERDICT for row in endpoint.rows)


def has_traffic_keys(session: Session) -> bool:
    """True when the session holds a cipher key that passed a check (neither ``Unverified``
    nor ``Rejected``)."""
    return any(row.kind == "key" and check_name(row) not in NOT_TRAFFIC_KEY_CHECKS
               for row in session.rows)


def exported_pids(session: Session, data: SummaryInput) -> List[int]:
    """The session's endpoint pids whose K is in the key log, ascending."""
    exported = data.exported_pids or frozenset()
    return sorted(endpoint.pid for endpoint in session.endpoints if endpoint.pid in exported)


def session_export_status(session: Session, data: SummaryInput) -> str:
    """The session's key-log status: one of the ``EXPORT_*`` constants."""
    if data.exported_pids is None:
        return EXPORT_NOT_REQUESTED
    if exported_pids(session, data):
        return EXPORT_INCLUDED
    if any(endpoint.pid in data.no_cookie_pids for endpoint in session.endpoints):
        return EXPORT_NO_COOKIE
    if not any(has_recovered_k(endpoint) for endpoint in session.endpoints):
        return EXPORT_KEYS_ONLY if has_traffic_keys(session) else EXPORT_NO_K
    return EXPORT_LEFT_OUT


def _field(label: str, text: str, width: int = FIELD_WIDTH) -> str:
    """``  Label:    text`` with the text at column *width* after the indent."""
    return ITEM_INDENT + (label + ":").ljust(width) + text


def _join_sections(sections: Sequence[List[str]]) -> List[str]:
    lines: List[str] = []
    for section in sections:
        lines += ([""] if lines else []) + section
    return lines


# --------------------------------------------------------------------------- counts

def _material_pids(sessions: Sequence[Session]) -> int:
    """Distinct pids that hold recovered material (endpoints of any session)."""
    return len({endpoint.pid for session in sessions for endpoint in session.endpoints})


def _counts_lines(data: SummaryInput) -> List[str]:
    """``Processes: 69 read, 32 analysed, 23 with recovered material`` and ``Sessions:  12``."""
    processes = "%d read, %d analysed, %d with recovered material" % (
        data.processes_scanned, data.processes_analysed, _material_pids(data.sessions))
    return ["Processes: " + processes, "Sessions:  %d" % len(data.sessions)]


# --------------------------------------------------------------------------- session table

def _processes_cell(session: Session) -> str:
    """``openssh:10000 <-> openssh:10137``: at most :data:`MAX_LISTED_ENDPOINTS`, then
    `` +N more``."""
    names = ["%s:%d" % (process_name(endpoint), endpoint.pid) for endpoint in session.endpoints]
    extra = len(names) - MAX_LISTED_ENDPOINTS
    shown = ENDPOINT_SEPARATOR.join(names[:MAX_LISTED_ENDPOINTS])
    return shown + (" +%d more" % extra if extra > 0 else "")


def _cipher_cell(session: Session) -> str:
    return "/".join(short_cipher(name) for name in session.ciphers) or "-"


def _unverified_count(rows) -> int:
    return sum(1 for row in rows if is_unverified(row))


def _key_log_cell(session: Session, data: SummaryInput) -> str:
    return KEY_LOG_CELLS.get(session_export_status(session, data), "Skipped")


def _session_cells(session: Session, data: SummaryInput) -> List[str]:
    return [str(session.index), _processes_cell(session), _cipher_cell(session),
            best_check(session), str(_unverified_count(session.rows)),
            _key_log_cell(session, data)]


def _session_table(data: SummaryInput) -> List[str]:
    return table_lines(TABLE_HEADER, [_session_cells(s, data) for s in data.sessions])


# --------------------------------------------------------------------------- material, legend

def _material_line(label: str, rows: list) -> str:
    unverified = _unverified_count(rows)
    suffix = " (%d unverified)" % unverified if unverified else ""
    return ITEM_INDENT + label.ljust(MATERIAL_LABEL_WIDTH) + str(len(rows)) + suffix


def _material_section(sessions: Sequence[Session]) -> List[str]:
    rows = [row for session in sessions for row in session.rows]
    lines = ["Material records: %d" % len(rows)]
    for kind, label in MATERIAL_KINDS:
        lines.append(_material_line(label, [row for row in rows if row.kind == kind]))
    return lines


def _occurring_checks(sessions: Sequence[Session]) -> List[str]:
    """Check names of the sessions' best checks and of every record, in rank order."""
    names = {best_check(session) for session in sessions}
    names |= {check_name(row) for session in sessions for row in session.rows}
    return [name for name in CHECK_ORDER if name in names]


def _verification_section(sessions: Sequence[Session]) -> List[str]:
    names = _occurring_checks(sessions)
    width = max(len(name) for name in names) + len(COLUMN_GAP)
    lines = [ITEM_INDENT + name.ljust(width) + CHECK_LEGEND[name] for name in names]
    return [LEGEND_TITLE] + lines + [ITEM_INDENT + note for note in VERIFICATION_NOTES]


# --------------------------------------------------------------------------- Wireshark

def _keylog_line_count(data: SummaryInput) -> Optional[int]:
    """*keylog_lines*, else the leading number of the ``wireshark`` file's detail."""
    if data.keylog_lines is not None:
        return data.keylog_lines
    for export in data.files:
        words = export.detail.split()
        if export.label == "wireshark" and words and words[0].isdigit():
            return int(words[0])
    return None


def _exported_text(count: int, data: SummaryInput) -> str:
    """``9 sessions, 10 SHARED_SECRET entries`` (the entries only when known)."""
    entries = _keylog_line_count(data)
    text = counted(count, "session")
    if entries is None:
        return text
    return text + ", " + counted(entries, "SHARED_SECRET entry", "SHARED_SECRET entries")


def _skipped_lines(statuses: List[str]) -> List[str]:
    lines = []
    for status, reason in SKIP_REASONS:
        if statuses.count(status):
            lines.append(_field("Skipped", "%s; %s" % (counted(statuses.count(status),
                                                                "session"), reason)))
    return lines


def _keys_only_hint(statuses: List[str]) -> List[str]:
    """:data:`KEYS_ONLY_HINT` when a session has traffic keys but no K, else nothing."""
    return [ITEM_INDENT + KEYS_ONLY_HINT] if EXPORT_KEYS_ONLY in statuses else []


def _wireshark_section(data: SummaryInput) -> List[str]:
    if data.exported_pids is None:
        return ["Wireshark:", ITEM_INDENT + WIRESHARK_NOT_REQUESTED]
    statuses = [session_export_status(session, data) for session in data.sessions]
    exported = _field("Exported", _exported_text(statuses.count(EXPORT_INCLUDED), data))
    return ["Wireshark:", exported] + _skipped_lines(statuses) + _keys_only_hint(statuses)


# --------------------------------------------------------------------------- Files

def _file_label(export: ExportFile) -> str:
    return FILE_LABELS.get(export.label, export.label)


def _file_text(export: ExportFile) -> str:
    """The path, or ``not written (refused: <reason>)`` for an export not written."""
    if export.path == NOT_WRITTEN_PATH:
        return "not written (%s)" % export.detail.strip()
    return export.path


def _files_section(files: Sequence[ExportFile]) -> List[str]:
    width = max([FIELD_WIDTH] + [len(_file_label(f)) + 1 + len(COLUMN_GAP) for f in files])
    return ["Files:"] + [_field(_file_label(f), _file_text(f), width) for f in files]


# --------------------------------------------------------------------------- public API

def _session_sections(data: SummaryInput) -> List[List[str]]:
    sessions = data.sessions
    return [_session_table(data), _material_section(sessions), _verification_section(sessions),
            _wireshark_section(data)]


def overview_lines(data: SummaryInput) -> List[str]:
    """The overview body (no title): counts, session table, material records, verification
    legend, Wireshark and ``Files`` (when there are files), separated by empty lines; with no
    sessions the counts are followed by :data:`NO_SESSIONS_HINT` instead."""
    sections = [_counts_lines(data)]
    sections += _session_sections(data) if data.sessions else [[NO_SESSIONS_HINT]]
    if data.files:
        sections.append(_files_section(data.files))
    return _join_sections(sections)
