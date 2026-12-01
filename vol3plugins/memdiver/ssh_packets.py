"""Collect SSH packets and timing information for ``--dump-packets`` and ``--dump-pcap``.

Pure functions over one process's :class:`ssh_engine.Memory` and its
:class:`ssh_engine.Analysis` (no Volatility):

* :func:`packet_records` -- every SSH binary packet whose tag VERIFIES under a key row the
  plugin reports as proven (``ssh_engine.is_proven``), as ``residue_proof`` packet records:
  ``chacha20-poly1305@openssh.com`` keys by mode P (wire or in-place form), ``hmac-sha2-256``
  MAC keys by mode A (plaintext packet + tag) and mode C (ciphertext + tag, decrypted with one
  of the process's AES keys). Each record gets ``layer``, ``pid``, ``process``, ``direction``
  (the row's: ``c2s`` / ``s2c``, or the raw ``in`` / ``out`` / ``recv`` / ``trans`` when the
  role is unknown), ``key_label`` and ``session``: the fingerprints of the process's proven
  c2s / s2c keys, so the client and the server of one connection land in one session.
* :func:`session_time` -- the boot-clock time of the session's keys, read only where the
  structure is anchored: OpenSSH 9.6 ``session_state.rekey_time`` (``session_state + 440``,
  ``monotime()`` seconds = CLOCK_BOOTTIME, set at the key exchange), found through the
  ``newkeys`` slot that ``ssh_engine.openssh_structure_role`` validates; Dropbear 2022.83's
  three equal monotonic-second fields at ``ses.keys - 0x30``, ``- 0x10`` and ``+ 0x90``
  (session start / last key exchange; the field names are not confirmed), anchored on the
  ``ses.keys`` pointer that ``ssh_engine.dropbear_keys_modes`` validates. Both anchors are
  read from ``Analysis.anchors`` (located once by ``ssh_engine.analyze``); the offsets come
  from ``ssh_engine``'s pinned-layout table.

The search is bounded by a per-process deadline (:data:`EXPORT_BUDGET_S`).
Module-level imports: standard library and siblings only.
"""
import time

from ..linux import packet_records as residue_records
from ..linux.secrets import chacha
from . import ssh_engine, ssh_memproof

EXPORT_BUDGET_S = 120.0
OPENSSH_REKEY_TIME = ssh_engine.OPENSSH_REKEY_TIME     # pinned layouts live in ssh_engine
DROPBEAR_TIME_SLOTS = ssh_engine.DROPBEAR_TIME_SLOTS
MAX_BOOT_SECONDS = 10 ** 8          # ~3 years of uptime: a plausible monotime() value


def _unique(rows):
    seen, out = set(), []
    for row in rows:
        if row.key not in seen:
            seen.add(row.key)
            out.append(row)
    return out


def session_label(rows, pid):
    """``ssh c2s:<fp> s2c:<fp>`` of the process's proven cipher keys, else ``pid <pid>``."""
    keys = {}
    for row in rows:
        if row.kind == "key" and ssh_engine.is_proven(row.proven) and row.direction in ("c2s", "s2c"):
            keys.setdefault(row.direction, residue_records.key_fingerprint(row.key))
    if not keys:
        return "pid %s" % pid
    return "ssh " + " ".join("%s:%s" % (d, keys[d]) for d in ("c2s", "s2c") if d in keys)


def _label(row):
    return "memdiver.ssh %s tier %s %s %s %s (%s)" % (
        row.implementation, row.tier, row.direction, row.kind, row.cipher, row.proven)


def _row_records(search, row, encs):
    if ssh_memproof.is_chacha_key(row):
        return residue_records.ssh_chacha_records(chacha, search.memory, row.key,
                                                  deadline=search.deadline)
    if row.kind == "mac" and ssh_memproof.residue_mac(row.cipher, row.key):
        records = residue_records.residue_records_a(search, row.key)
        for enc in encs:
            if search.expired():
                break
            records += residue_records.residue_records_c(search, enc, [row.key])
        return records
    return []


def packet_records(memory, analysis, pid=None, process=None, layer=None,
                   budget_s=EXPORT_BUDGET_S, birth=None):
    """Packet records of every proven key row of *analysis* (see the module doc); *birth*
    (a ``key_birth`` block, or None) is attached to each."""
    proven = _unique(r for r in analysis.rows if ssh_engine.is_proven(r.proven))
    if not proven:
        return []
    search = ssh_memproof.MemoryProver(memory, budget_s).residue()
    encs = ssh_memproof._partners(analysis.rows)[0]
    session = session_label(analysis.rows, pid)
    records = []
    for row in proven:
        if search.expired():
            break
        for record in _row_records(search, row, encs):
            record.update(pid=pid, process=process, layer=layer, direction=row.direction,
                          session=session, implementation=row.implementation,
                          key_label=_label(row), key_birth=birth)
            records.append(record)
    return records


def _anchor(analysis, name, locate):
    """``analysis.anchors[name]`` when the analysis searched for it, else ``locate()`` (a
    bare *memory* call, or an ``--implementation`` that skipped that structure)."""
    if analysis is not None and name in analysis.anchors:
        return analysis.anchors[name]
    return locate()


def _locate_session_state(memory):
    encs = ssh_engine.find_openssh_newkeys(memory)
    return ssh_engine.openssh_structure_role(memory, encs) if encs else None


def _locate_ses_keys(memory):
    return ssh_engine.dropbear_keys_modes(memory, ssh_engine.find_chacha_pairs(memory))[1]


def openssh_rekey_time(memory, analysis=None):
    """``(seconds, va)`` of OpenSSH ``session_state.rekey_time`` or ``None``."""
    structure = _anchor(analysis, "session_state", lambda: _locate_session_state(memory))
    if structure is None:
        return None
    address = structure[1] + OPENSSH_REKEY_TIME
    value = memory.qword(address)
    if not value or value >= MAX_BOOT_SECONDS:
        return None
    return value, address


def dropbear_session_time(memory, analysis=None):
    """``(seconds, va of the first field)`` when Dropbear's three fields agree, else None."""
    recv_slots = _anchor(analysis, "ses.keys", lambda: _locate_ses_keys(memory))
    for _va, slots in sorted(recv_slots.items()):
        for slot in slots:
            values = {memory.qword(slot + offset) for offset in DROPBEAR_TIME_SLOTS}
            value = values.pop() if len(values) == 1 else None
            if value and value < MAX_BOOT_SECONDS:
                return value, slot + DROPBEAR_TIME_SLOTS[0]
    return None


def session_time(memory, analysis):
    """``(seconds, source, clock label, monotonic)`` of the process's session, or ``None``."""
    implementations = {r.implementation for r in analysis.rows if ssh_engine.is_proven(r.proven)}
    if any(name.startswith("openssh") for name in implementations):
        found = openssh_rekey_time(memory, analysis)
        if found is not None:
            return (found[0], "session_state.rekey_time@%#x (OpenSSH 9.6 x86_64, set at the key "
                              "exchange)" % found[1], "boottime (OpenSSH monotime() seconds)", False)
    if "dropbear" in implementations:
        found = dropbear_session_time(memory, analysis)
        if found is not None:
            return (found[0], "ses@%#x (ses.keys-0x30/-0x10/+0x90, three equal fields: session "
                              "start / last key exchange; field names unconfirmed)" % found[1],
                    "monotonic (Dropbear monotonic_now() seconds)", True)
    return None
