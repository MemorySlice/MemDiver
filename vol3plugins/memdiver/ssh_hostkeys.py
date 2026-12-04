"""Recover shielded OpenSSH private keys and verify them against their public keys.

Usage::

    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.ssh_hostkeys     # every OpenSSH process
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.ssh_hostkeys --pid 10005
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.ssh_hostkeys --all
    vol -p <vol3plugins> -f sshd.msl memdiver.ssh_hostkeys                     # a .msl slice
    vol -p <vol3plugins> -f win10.raw memdiver.ssh_hostkeys                    # a Windows x64 image
    vol -p <vol3plugins> ... memdiver.ssh_hostkeys --export-dir DIR            # OpenSSH key files

OpenSSH (>= 8.1) keeps its long-lived private keys -- sshd's host keys, ``ssh-agent``'s
identities -- *shielded*: AES-256-CTR under the SHA-512 of a 16 KiB random pre-key that lives
in the same process (``linux.secrets.openssh_shield`` documents the format). The plugin finds
each ``struct sshkey`` by its four trailing shield members, reads the pre-key and the blob,
unshields it and proves the result from the image alone: the plaintext parses as one OpenSSH
private serialisation with its ``01 02 03 ...`` padding AND the private part re-derives the
public key (Ed25519 seed -> public key, ECDSA ``d * G == Q`` on the curve, RSA ``n == p * q``,
``e * d == 1 mod lcm(p-1, q-1)``, ``iqmp``). For Ed25519 the struct's own ``ed25519_pk`` member
must point at the same public key (``struct-pk``) when the member is found.

One row per key: ``Verdict`` is ``proven``, ``rejected`` (decrypted, a check failed) or
``unverified`` (DSA, XMSS, certificate and FIDO ``sk-`` keys: named in ``Detail``, never
proven). ``Fingerprint`` is the public key's ``SHA256:`` fingerprint as ``ssh-keygen -l``
prints it; ``ShieldVA`` is the address of the struct's ``shielded_private`` member. Rows never
hold private key bytes. Per process one ``summary`` row (bytes read, candidates, seconds).
Refusals are rows (Verdict ``refused``, Detail ``<code>: ...``), not tracebacks: ``no_kernel``
(a full image without symbols: pass ``-s <dir with the ISF>``), ``non_linux_kernel`` (a
macOS kernel image), ``pid_not_found``,
``comm_not_found``, ``output_exists``, ``export_failed``. No OpenSSH process at all is one
``none`` row (``no_openssh_process``), not an error.

Selection: a ``.msl`` slice is one process. On an image the default is every process named
``sshd``, ``sshd-session``, ``sshd-auth``, ``ssh-agent`` or ``ssh``; ``--pid`` / ``--comm``
select a union of processes instead; ``--all`` scans every process with an address space.
On a Windows image the names match with or without ``.exe`` (``sshd.exe``).
Only writable mappings are read unless ``--all-regions``, at most ``--max-mb`` MiB each.

``--export-dir DIR`` (created 0700 when missing) writes, for each distinct proven key, an
unencrypted OpenSSH private key file ``<type>-<sha256 prefix>.key`` (mode 0600, loadable by
``ssh-keygen -y -f``) and its ``.pub`` line, plus ``fingerprints.json`` (types, fingerprints,
holders; no private bytes). Existing files are never overwritten (a ``refused`` row).

It needs neither MemDiver nor a crypto library. Import rule of this directory: standard
library, ``volatility3`` and sibling modules only.
"""
import hashlib
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import recovery_report
from . import process_scope
from ..linux.secrets import aes, ed25519, nist_ec
from ..linux.secrets import openssh_shield as shield

vollog = logging.getLogger(__name__)

PLUGIN = "memdiver.ssh_hostkeys"
OPENSSH_PROCESSES = ("sshd", "sshd-session", "sshd-auth", "ssh-agent", "ssh")
FINGERPRINTS_FILE = "fingerprints.json"
COLUMNS = [("PID", int), ("Process", str), ("ShieldVA", format_hints.Hex), ("KeyType", str),
           ("Size", str), ("Verdict", str), ("Checks", str), ("Fingerprint", str),
           ("Detail", str)]


def refusal_row(code: str, detail: str, pid: int = -1, comm: str = "-") -> Tuple:
    return (pid, comm, format_hints.Hex(0), "-", "-", "refused", "-", "-",
            "%s: %s" % (code, detail))


def info_row(verdict: str, detail: str, pid: int = -1, comm: str = "-") -> Tuple:
    return (pid, comm, format_hints.Hex(0), "-", "-", verdict, "-", "-", detail)


class LayerReader(object):
    """``read(va, length)`` -> bytes or None over one process layer (absent pages: None)."""

    def __init__(self, layer):
        self.layer = layer

    def __call__(self, va: int, length: int) -> Optional[bytes]:
        try:
            return bytes(self.layer.read(va, length))
        except (exceptions.InvalidAddressException, OverflowError, ValueError):
            return None


class Scanned(object):
    """One process: its target, the keys found and the scan stats."""

    def __init__(self, target, keys: List[Dict[str, Any]], stats: Dict[str, Any]):
        self.target, self.keys, self.stats = target, keys, stats

    @property
    def pid(self) -> int:
        return int(self.target.pid) if self.target.pid is not None else -1

    @property
    def name(self) -> str:
        return self.target.name or "-"


class SSHHostKeys(interfaces.plugins.PluginInterface):
    """Unshields OpenSSH private keys (sshd host keys, ssh-agent keys) and proves them."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements(
            "Process IDs to scan (default on an image: every OpenSSH process)") + [
            process_scope.comm_requirement("Process names to scan (task comm, exact match) "
                                           "instead of the OpenSSH ones"),
            requirements.BooleanRequirement(
                name="all", optional=True, default=False,
                description="Scan every process with an address space"),
        ] + process_scope.read_requirements() + [
            requirements.StringRequirement(
                name="export_dir", optional=True,
                description="Write the proven keys as OpenSSH private key files (0600) and "
                            "%s to this directory (never overwrites)" % FINGERPRINTS_FILE),
        ]

    # ------------------------------------------------------------------ selection

    def _targets(self) -> Tuple[List[Any], List[Tuple]]:
        """``(targets, rows)``: the ``.msl`` slice, or the selected image processes."""
        base = process_scope.base_layer(self.context, self.config)
        metadata = self.context.layers[base].metadata
        if metadata.get("msl"):
            return [process_scope.msl_target(self.context, base, metadata, [],
                                             bool(self.config.get("all_regions")))], []
        refusal = process_scope.non_linux_refusal(self.context, self.config, windows_ok=True)
        if refusal is not None:
            return [], [refusal_row(*refusal)]
        if process_scope.is_windows_image(self.context, self.config):
            return self._windows_targets()
        if process_scope.kernel_module(self.context, self.config) is None:
            return [], [refusal_row("no_kernel", "a full image needs its kernel symbols "
                                    "(-s <dir with the ISF>); or pass a .msl process slice")]
        pids = [int(pid) for pid in self.config.get("pid", None) or []]
        comms = list(self.config.get("comm", None) or [])
        if self.config.get("all"):
            return self._process_targets([], [], False)
        if not pids and not comms:
            return self._process_targets([], list(OPENSSH_PROCESSES), True)
        return self._process_targets(pids, comms, False)

    def _windows_targets(self) -> Tuple[List[Any], List[Tuple]]:
        """The same selection on a Windows image (``memdiver.windows_scope``): ``--all``,
        ``--pid`` / ``--comm``, else the OpenSSH process names (``sshd.exe`` matches ``sshd``)."""
        pids = [int(pid) for pid in self.config.get("pid", None) or []]
        comms = list(self.config.get("comm", None) or [])
        default_scope = not self.config.get("all") and not pids and not comms
        wanted = (lambda name: name in OPENSSH_PROCESSES) if default_scope else None
        selection = process_scope.windows_selection(self.context, self.config, pids, comms,
                                                    wanted)
        if selection is None:
            return [], [refusal_row(process_scope.NO_WINDOWS_KERNEL,
                                    process_scope.NO_WINDOWS_KERNEL_DETAIL)]
        targets, missing_pids, missing_names = selection
        if default_scope:
            return targets, [] if targets else [info_row(
                "none", "no_openssh_process: no process named %s" % ", ".join(OPENSSH_PROCESSES))]
        rows = [refusal_row("pid_not_found", "no process with an address space has pid %d"
                            % pid, pid) for pid in missing_pids]
        rows += [refusal_row("comm_not_found", "no process named %r" % name, comm=name)
                 for name in missing_names]
        return targets, rows

    def _process_targets(self, pids: List[int], comms: List[str],
                         default_scope: bool) -> Tuple[List[Any], List[Tuple]]:
        tasks = process_scope.selected_tasks(self.context, self.config["kernel"], pids, comms)
        tasks, _dropped = process_scope.dedup_by_mm(tasks)
        all_regions = bool(self.config.get("all_regions"))
        targets, seen, names = [], set(), set()
        for task in sorted(tasks, key=lambda t: int(t.pid)):
            pid, name = int(task.pid), process_scope.comm(task)
            seen.add(pid)
            names.add(name)
            try:
                layer = task.add_process_layer()
            except exceptions.InvalidAddressException:
                layer = None
            if layer:
                targets.append(process_scope.Target(
                    layer, process_scope.vma_sections(task, all_regions), pid, name,
                    "process:%d" % pid))
        if default_scope:
            rows = [] if targets else [info_row("none", "no_openssh_process: no process named %s"
                                                % ", ".join(OPENSSH_PROCESSES))]
            return targets, rows
        rows = [refusal_row("pid_not_found", "no task with an address space has pid %d" % pid,
                            pid) for pid in pids if pid not in seen]
        rows += [refusal_row("comm_not_found", "no process named %r" % name, comm=name)
                 for name in comms if name not in names]
        return targets, rows

    # ------------------------------------------------------------------ scan

    def _scan(self, target) -> Scanned:
        began = time.monotonic()
        segments = process_scope.target_segments(self.context, self.config, target)
        read = LayerReader(self.context.layers[target.layer_name])
        keys, found = [], 0
        for va, data in segments:
            for candidate in shield.candidates(data, va):
                found += 1
                key = shield.examine(read, candidate, aes, ed25519, nist_ec)
                if key is not None:
                    keys.append(key)
        stats = {"bytes": sum(len(data) for _va, data in segments), "runs": len(segments),
                 "candidates": found, "seconds": round(time.monotonic() - began, 3)}
        vollog.info("%s: pid %s (%s) %.1f MiB, %d candidate(s), %d key(s), %.1f s", PLUGIN,
                    target.pid, target.name, stats["bytes"] / 1048576.0, found, len(keys),
                    stats["seconds"])
        return Scanned(target, sorted(keys, key=lambda k: k["va"]), stats)

    # ------------------------------------------------------------------ rows

    @staticmethod
    def _key_row(scanned: Scanned, key: Dict[str, Any]) -> Tuple:
        return (scanned.pid, scanned.name, format_hints.Hex(key["va"]), key["type"],
                key["size"], key["verdict"], shield.checks_text(key["checks"]),
                key["fingerprint"], key["detail"])

    @staticmethod
    def _summary_row(scanned: Scanned) -> Tuple:
        stats = scanned.stats
        proven = sum(1 for key in scanned.keys if key["verdict"] == shield.PROVEN)
        return info_row("summary", "%.1f MiB read in %d run(s), %d shield candidate(s), "
                        "%d key(s) (%d proven), %.1f s" % (
                            stats["bytes"] / 1048576.0, stats["runs"], stats["candidates"],
                            len(scanned.keys), proven, stats["seconds"]),
                        scanned.pid, scanned.name)

    def _rows(self) -> List[Tuple]:
        targets, rows = self._targets()
        results = [self._scan(target) for target in targets]
        for scanned in results:
            rows.extend(self._key_row(scanned, key) for key in scanned.keys)
            rows.append(self._summary_row(scanned))
        if self.config.get("export_dir"):
            rows.extend(self._export(results))
        return rows

    # ------------------------------------------------------------------ --export-dir

    @staticmethod
    def _distinct_proven(results: List[Scanned]) -> List[Dict[str, Any]]:
        """One entry per proven public key: the key plus every (pid, process, va) holding it."""
        by_blob: Dict[bytes, Dict[str, Any]] = {}
        for scanned in results:
            for key in scanned.keys:
                if key["verdict"] != shield.PROVEN:
                    continue
                entry = by_blob.setdefault(key["public_blob"], {"key": key, "holders": []})
                entry["holders"].append({"pid": scanned.pid, "process": scanned.name,
                                         "shield_va": key["va"]})
        return sorted(by_blob.values(), key=lambda e: (e["key"]["type"], e["key"]["fingerprint"]))

    @staticmethod
    def _file_stem(key: Dict[str, Any]) -> str:
        return "%s-%s" % (key["type"].split("@")[0],
                          hashlib.sha256(key["public_blob"]).hexdigest()[:16])

    def _export(self, results: List[Scanned]) -> List[Tuple]:
        directory = str(self.config.get("export_dir"))
        entries = self._distinct_proven(results)
        files = {FINGERPRINTS_FILE: self._fingerprints_text(entries)}
        for entry in entries:
            key, stem = entry["key"], self._file_stem(entry["key"])
            comment = "memdiver %s" % key["fingerprint"]
            files[stem + ".key"] = shield.openssh_private_key_file(
                key["private"], key["public_blob"], comment)
            files[stem + ".pub"] = shield.public_key_line(key["public_blob"], comment) + "\n"
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            existing = sorted(name for name in files if os.path.lexists(os.path.join(directory, name)))
            if existing:
                return [refusal_row("output_exists", "never overwrites: %s in %s" % (
                    ", ".join(existing), directory))]
            for name, text in sorted(files.items()):
                write_private_file(os.path.join(directory, name), text)
        except (OSError, ValueError) as error:
            return [refusal_row("export_failed", "%s: %s" % (type(error).__name__, error))]
        return [info_row("written", "--export-dir %s: %d proven key(s) as OpenSSH private key "
                         "files (0600) + %s" % (directory, len(entries), FINGERPRINTS_FILE))]

    @staticmethod
    def _fingerprints_text(entries: List[Dict[str, Any]]) -> str:
        document = {"tool": PLUGIN, "keys": [
            {"type": e["key"]["type"], "size": e["key"]["size"],
             "fingerprint": e["key"]["fingerprint"],
             "public_key": shield.public_key_line(e["key"]["public_blob"]),
             "checks": shield.checks_text(e["key"]["checks"]),
             "file": SSHHostKeys._file_stem(e["key"]) + ".key", "holders": e["holders"]}
            for e in entries]}
        return json.dumps(document, indent=1, sort_keys=True) + "\n"

    def run(self):
        rows = self._rows()
        for row in rows:
            if row[5] == "refused":
                vollog.error("%s refused: %s", PLUGIN, row[8])
        return recovery_report.grid(
            "memdiver.ssh_hostkeys", COLUMNS, ((0, row) for row in rows),
            (("PID", "Process", "Verdict"),
             ("KeyType", "Size", "ShieldVA"),
             ("Fingerprint",),
             ("Checks",),
             ("Detail",)),
            "No SSH private key records found.")


def write_private_file(path: str, text: str) -> None:
    """Create ``path`` with mode 0600 and write ``text``; ``FileExistsError`` when it exists."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
