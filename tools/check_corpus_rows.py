#!/usr/bin/env python3
"""Check plugin rows against a corpus capture's ground truth (the Playwright corpus suite's oracle).

    python tools/check_corpus_rows.py <check> <corpus_dir> <stem> <rows.json> [--export <file>]
    python tools/check_corpus_rows.py --list
    python tools/check_corpus_rows.py --make-msl <out.msl> <corpus_dir> <run>:<initiator|responder>

``rows.json`` is the plugin table as the web UI / ``memdiver vol3 exec`` returns it: a JSON list of
``{column: value}`` objects, an object with a ``rows`` list (the ``vol3_exec_result`` payload), an
in-process run's ``{columns, rows: [{values}]}``, or either inside a ``{payload}`` task-result envelope.
The checkers are the corpus gate's own (``tests/corpus_truth.py``), so the expected values exist once.

``--export`` names the file the plugin's own ``--export`` wrote (dmsetup lines, ``wireguard.json``,
``/proc/keys`` text, ``fscrypt.json``, ``ecryptfs.json``, a Wireshark key log, ``*.wg-transport.json``);
checks that read one verify it too, and a check without an export checker ignores the flag.

``stem`` is a capture's file stem (``<corpus_dir>/<stem>.secrets.json``) or one of its short aliases
(``4level``, ``la57``, ``v2b`` ...). The ``.msl`` and wireguard-go checks take ``<session>[:<role>]``
and ``<run>:<role>`` inside their own corpus directories. Prints one line of JSON
``{check, stem, ok, detail}`` and exits 0 (ok), 1 (a check failed) or 2 (bad input).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tests import corpus_truth as T  # noqa: E402

CAPTURE_STEM = "ubuntu-24.04-secrets-x86-%s_6.8.0-136-generic"
STEM_ALIASES = {
    "4level": "4level", "la57": "la57", "v2b": "4level-v2b", "v2d": "4level-v2d", "v2e": "4level-v2e",
    "v2f-traffic": "4level-v2f-traffic", "v2g-wggo-traffic": "4level-v2g-wggo-traffic",
    "la57-v2c": "la57-v2c", "v2c": "la57-v2c",
}
SSH_MSL_SESSIONS = ("S_go", "S_go_aes", "S_libssh", "S_libssh_r1", "S_libssh_r2", "S_libssh_r3", "S_libssh_r4",
                    "S_libssh_r5", "S_paramiko:client", "S_paramiko:server", "S_wolfssh")
WG_GO_RUNS = tuple("%s:%s" % (run, role) for run in (
    "run_20260808_125548", "run_20260810_120411", "run_20260821_140530_copyfate1",
    "run_20260821_141224_copyfate2", "run_20261112_124707_psk") for role in ("initiator", "responder"))
EXIT_OK, EXIT_FAILED, EXIT_BAD_INPUT = 0, 1, 2


class BadInput(Exception):
    """The command line, rows file or ground truth could not be used (exit 2, not a verdict)."""


@dataclass(frozen=True)
class Check:
    """One ground-truth check: the plugin whose rows it reads, the captures it applies to, its checker."""
    plugin: str
    stems: tuple
    run: Callable  # (rows, corpus_dir, stem) -> detail string; raises AssertionError on a wrong value
    args: tuple = ()  # plugin arguments the rows must have been produced with
    subdir: str = ""  # the checked corpus sub-directory (empty: the capture directory itself)
    export_check: Optional[Callable] = None  # (export file, corpus_dir, stem, rows) -> detail; raises AssertionError


def full_stem(stem: str) -> str:
    return stem if stem.startswith("ubuntu-") else CAPTURE_STEM % STEM_ALIASES.get(stem, stem)


def load_sidecar(corpus_dir: Path, stem: str) -> dict:
    path = corpus_dir / (full_stem(stem) + ".secrets.json")
    if not path.is_file():
        raise BadInput("ground truth not found: %s" % path)
    return json.loads(path.read_text())


def _sidecar_check(checker: Callable) -> Callable:
    def run(rows: list, corpus_dir: Path, stem: str) -> str:
        checker(rows, load_sidecar(corpus_dir, stem))
        return "%d rows match %s" % (len(rows), full_stem(stem) + ".secrets.json")
    return run


def _btf(rows: list, corpus_dir: Path, stem: str) -> str:
    compared = T.assert_btf_layouts(rows, load_sidecar(corpus_dir, stem))
    assert compared, "no struct of the rows is in the sidecar's pahole table"
    return "%d structs agree with pahole" % compared


def _split_role(stem: str) -> tuple:
    name, _sep, role = stem.partition(":")
    return name, role


def _ssh_msl(rows: list, corpus_dir: Path, stem: str) -> str:
    session, role = _split_role(stem)
    path = corpus_dir / session / "gt.json"
    if not path.is_file():
        raise BadInput("ground truth not found: %s" % path)
    truth = json.loads(path.read_text())
    procs = [p for p in (truth if isinstance(truth, list) else [truth]) if not role or p["role"] == role]
    if len(procs) != 1:
        raise BadInput("%s: %d processes match role %r; use <session>:<role>" % (session, len(procs), role))
    T.assert_ssh_msl_slice(rows, procs[0])
    return "%s %s slice" % (session, procs[0]["role"])


def _wg_go(rows: list, corpus_dir: Path, stem: str) -> str:
    run, role = _split_role(stem)
    if role not in ("initiator", "responder") or not (corpus_dir / run).is_dir():
        raise BadInput("want <run_dir>:<initiator|responder> inside %s, got %r" % (corpus_dir, stem))
    T.assert_wg_go_archive_rows(rows, corpus_dir / run, role)
    return "%s %s keys match the rig" % (run, role)


# --------------------------------------------------------------------------- export-file checks
# Each reads the file the plugin's own ``--export`` wrote, as the corpus gate does.

def _read_export(export: Path) -> str:
    if not export.is_file():
        raise BadInput("export file not found: %s" % export)
    return export.read_text()


def _dmsetup_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    devices = {d["name"]: d for d in load_sidecar(corpus_dir, stem)["dmcrypt"]}
    lines = _read_export(export).splitlines()
    assert sorted(lines) == sorted("%s: %s" % (n, d["dm_table_showkeys"]) for n, d in devices.items()), lines
    return "%d dmsetup lines equal the sidecar's table" % len(lines)


def _wireguard_json_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    """C-WG1: each sidecar interface proven in ``wireguard.json`` with its private key, port and peers."""
    truth = load_sidecar(corpus_dir, stem)
    report = json.loads(_read_export(export))
    assert len(report) == len(truth["wireguard"]) >= 2, len(report)
    for interface in truth["wireguard"]:
        [got] = [r for r in report if r["public_key"] == interface["public_key_b64"]]
        assert got["private_key"] == interface["private_key_b64"] and got["status"] == "proven"
        assert got["listen_port"] == interface["listen_port"]
        for expected in interface["peers"]:
            [peer] = [p for p in got["peers"] if p["public_key"] == expected["public_key_b64"]]
            assert peer["status"] == "proven" and peer["checks"]["O_dh"] == "pass"
            assert (peer["preshared_key"], peer["endpoint"], ",".join(peer["allowed_ips"])) == (
                expected["preshared_key_b64"], expected["endpoint"], expected["allowed_ips"])
    return "%d interfaces proven in wireguard.json" % len(report)


def _proc_keys_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    """C-KR1: the dump's keys equal the guest's ``/proc/keys`` (snapshot in the capture's ground-truth tarball)."""
    tarball = corpus_dir / (full_stem(stem) + ".secrets.tar.gz")
    if not tarball.is_file():
        raise BadInput("ground-truth tarball not found: %s" % tarball)
    with tarfile.open(tarball) as archive:
        expected = T._proc_keys(archive.extractfile("artefacts/proc_keys.txt").read().decode())
    mine = T._proc_keys(_read_export(export))
    T._assert_proc_keys_match(expected, mine)
    return "%d keyring rows match the guest's /proc/keys" % len(mine)


def _fscrypt_json_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    """The report lists every sidecar policy by key reference, with the master key where the sidecar has it."""
    report = {e["key_ref_hex"]: e for e in json.loads(_read_export(export))}
    for entry in load_sidecar(corpus_dir, stem)["fscrypt"]:
        assert entry["key_ref_hex"] in report, entry["key_ref_hex"]
    return "%d policies in fscrypt.json" % len(report)


def _ecryptfs_json_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    """C-EC1: ``ecryptfs.json`` has one file entry per table row."""
    files = json.loads(_read_export(export))["files"]
    assert len(files) == len(rows), (len(files), len(rows))
    return "%d file entries equal the table's rows" % len(files)


def _traffic_pcap(corpus_dir: Path, stem: str, name: str, scratch: Path) -> Path:
    tar = corpus_dir / (full_stem(stem) + ".traffic.tar")
    if not tar.is_file():
        raise BadInput("traffic capture not found: %s" % tar)
    return T.unpack_pcaps(tar, scratch) / name


def _ssh_wire_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    _read_export(export)
    with tempfile.TemporaryDirectory(prefix="corpus_pcap_") as scratch:
        return T.assert_ssh_wire_decrypt(export, _traffic_pcap(corpus_dir, stem, "ssh_lo.pcap", Path(scratch)))


def _wg_go_wire_export(export: Path, corpus_dir: Path, stem: str, rows: list) -> str:
    _read_export(export)
    with tempfile.TemporaryDirectory(prefix="corpus_pcap_") as scratch:
        pcap = _traffic_pcap(corpus_dir, stem, "wggo_gtgvA.pcap", Path(scratch))
        return T.assert_wg_transport_decrypts(pcap, export, T.WGGO3_TYPES, T.WGGO3_DECRYPTED)


_DM_ARGS = ("--export", "dmsetup", "--verbose")
_X86 = ("4level", "la57")
#: SSHKeys' flat table (its default ``--view sessions`` is a session tree, not the rows read here).
_SSH_ROWS = ("--view", "rows")
CHECKS = {
    "dmcrypt_keys": Check("linux.dmcrypt", _X86, _sidecar_check(T.assert_dmcrypt_keys), _DM_ARGS,
                          export_check=_dmsetup_export),
    "dmcrypt_oracles": Check("linux.dmcrypt", _X86, _sidecar_check(T.assert_dmcrypt_oracles), _DM_ARGS),
    "dmcrypt_nosymbols": Check("linux.dmcrypt", ("4level",), _sidecar_check(T.assert_dmcrypt_nosymbols),
                               ("--nosymbols", "--verbose")),
    "dmcrypt_aes192": Check("linux.dmcrypt", ("v2d",), _sidecar_check(T.assert_dmcrypt_aes192), _DM_ARGS,
                          export_check=_dmsetup_export),
    "dmcrypt_ciphers": Check("linux.dmcrypt", ("v2e",), _sidecar_check(T.assert_dmcrypt_ciphers), _DM_ARGS,
                          export_check=_dmsetup_export),
    "pslist_five_level": Check("linux.pslist", ("la57", "la57-v2c"), _sidecar_check(T.assert_la57_pslist)),
    "fscrypt_v1_master": Check("linux.fscrypt", ("4level",), _sidecar_check(T.assert_fscrypt_v1_master),
                               ("--export", "json"), export_check=_fscrypt_json_export),
    "fscrypt_per_file_proof": Check("linux.fscrypt", ("4level",), _sidecar_check(T.assert_fscrypt_per_file_proof),
                                    ("--export", "json")),
    "fscrypt_v1_descriptor": Check("linux.fscrypt", ("v2b",), _sidecar_check(T.assert_fscrypt_v1_descriptor),
                                   ("--export", "json")),
    "ecryptfs_rows": Check("linux.ecryptfs", _X86, _sidecar_check(T.assert_ecryptfs_rows), ("--export", "json"),
                         export_check=_ecryptfs_json_export),
    "keyring_fekek_token": Check("linux.keyring", ("4level",), _sidecar_check(T.assert_keyring_fekek_token),
                                 ("--export", "keyctl"), export_check=_proc_keys_export),
    "keyring_cryptsetup_fscrypt": Check("linux.keyring", ("v2b",),
                                        _sidecar_check(T.assert_keyring_cryptsetup_and_fscrypt), ("--verbose",)),
    "wireguard_rows": Check("linux.wireguard", ("4level", "la57", "v2f-traffic"),
                            _sidecar_check(T.assert_wireguard_rows), ("--export", "json"),
                            export_check=_wireguard_json_export),
    "ssh_structural": Check("memdiver.ssh.SSHKeys", _X86, _sidecar_check(T.assert_ssh_structural), _SSH_ROWS),
    "ssh_traffic": Check("memdiver.ssh.SSHKeys", ("v2f-traffic",), _sidecar_check(T.assert_ssh_traffic_rows),
                         ("--export", "wireshark") + _SSH_ROWS, export_check=_ssh_wire_export),
    "ssh_tier_a_by_pid": Check("memdiver.ssh.SSHKeys", ("v2b",), _sidecar_check(T.assert_ssh_tier_a_by_pid),
                               ("--pid", "<ssh_tier_a[0].pid>") + _SSH_ROWS),
    "ssh_msl_slice": Check("memdiver.ssh.SSHKeys", SSH_MSL_SESSIONS, _ssh_msl, _SSH_ROWS,
                           subdir="ssh-msl-corpus"),
    "sibling_groups": Check("memdiver.page_sharing.PageSharing", ("v2b", "v2c"),
                            _sidecar_check(T.assert_sibling_groups),
                            ("--comm", "dropbear", "sshd", "gocryptfs", "--group")),
    "lineage_pairs": Check("memdiver.page_sharing.PageSharing", ("v2c",), _sidecar_check(T.assert_lineage_rows),
                           ("--comm", "lineage_idle", "--pairs")),
    # One vol run per module (``--module`` takes one name), as the gate runs it.
    "btf_layouts": Check("linux.btf_layouts", _X86, _btf, ("--module", "wireguard")),
    "btf_layouts_dm_crypt": Check("linux.btf_layouts", _X86, _btf, ("--module", "dm_crypt")),
    "wireguard_go_image": Check("memdiver.wireguard_go.WireGuardGo", ("v2g-wggo-traffic",),
                                _sidecar_check(T.assert_wg_go_image_rows), ("--export", "keylog"),
                                export_check=_wg_go_wire_export),
    "wireguard_go_archive": Check("memdiver.wireguard_go.WireGuardGo", WG_GO_RUNS, _wg_go,
                                  subdir="wireguard-go-lifecycle"),
}


def _unwrap(document):
    """The run document inside a task-result envelope (``GET /api/tasks/<id>/result``)."""
    if isinstance(document, dict) and "rows" not in document and isinstance(document.get("payload"), dict):
        return document["payload"]
    return document


def _named_rows(document: dict) -> list:
    """An in-process run's ``{columns: [{name}], rows: [{values}]}`` as ``{column: value}`` objects."""
    names = [column["name"] for column in document["columns"]]
    return [dict(zip(names, row["values"])) for row in document["rows"]]


def _is_column_table(document) -> bool:
    return (isinstance(document, dict) and isinstance(document.get("columns"), list)
            and isinstance(document.get("rows"), list)
            and all(isinstance(r, dict) and "values" in r for r in document["rows"]))


def load_rows(path: Path) -> list:
    """The rows of a rows file: a list, an exec ``{rows}`` object, an in-process ``{columns, rows}``
    run, or either inside a task-result ``{payload}`` envelope (what the web UI fetches)."""
    try:
        document = _unwrap(json.loads(path.read_text()))
    except (OSError, ValueError) as error:
        raise BadInput("rows file unreadable: %s" % error) from error
    if _is_column_table(document):
        document = dict(document, rows=_named_rows(document))
    rows = document.get("rows") if isinstance(document, dict) else document
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise BadInput("rows file must hold a list of objects (or an object with a 'rows' list)")
    if isinstance(document, dict) and document.get("truncated"):
        raise BadInput("rows are truncated (%s of %s): rerun with a larger max_rows" % (
            len(rows), document.get("row_count")))
    return rows


def listing() -> list:
    return [{"check": name, "plugin": c.plugin, "stems": list(c.stems), "args": list(c.args),
             "corpus_subdir": c.subdir} for name, c in CHECKS.items()]


def verdict(check: str, corpus_dir: Path, stem: str, rows: list, export: Optional[Path] = None) -> dict:
    # The gate's checkers print per-row evidence (C-SIB1 ...); stdout carries only the verdict line.
    with contextlib.redirect_stdout(sys.stderr):
        return _verdict(check, corpus_dir, stem, rows, export)


def _run_check(check: str, corpus_dir: Path, stem: str, rows: list, export: Optional[Path]) -> str:
    """The rows' detail, plus the export file's when one was given and the check reads it."""
    spec = CHECKS[check]
    detail = spec.run(rows, corpus_dir / spec.subdir, stem)
    if export is not None and spec.export_check is not None:
        detail += "; " + spec.export_check(export, corpus_dir / spec.subdir, stem, rows)
    return detail


def _verdict(check: str, corpus_dir: Path, stem: str, rows: list, export: Optional[Path] = None) -> dict:
    try:
        detail = _run_check(check, corpus_dir, stem, rows, export)
        return {"check": check, "stem": stem, "ok": True, "detail": detail}
    except AssertionError as error:
        return {"check": check, "stem": stem, "ok": False, "detail": (str(error) or "assertion failed")[:600]}
    except (KeyError, IndexError, TypeError, ValueError) as error:
        return {"check": check, "stem": stem, "ok": False,
                "detail": "rows do not have the shape the plugin emits: %s: %s" % (type(error).__name__, error)}


def make_msl(corpus_dir: Path, stem: str, out: Path) -> dict:
    """Convert the ``post_active`` dump of a wireguard-go lifecycle run/role to *out* (``.msl``), as the gate does,
    so the web UI can open it. Returns ``{msl, pid}``."""
    from tests import _wg_go_corpus

    run, role = _split_role(stem)
    root = corpus_dir / "wireguard-go-lifecycle" / run
    dumps = [d for d in _wg_go_corpus.dumps(root, role) if _wg_go_corpus.phase(d) == "post_active"]
    if role not in _wg_go_corpus.ROLES or len(dumps) != 1:
        raise BadInput("want exactly one post_active dump for %s in %s (found %d)" % (stem, root, len(dumps)))
    pid = _wg_go_corpus.pid(root, role)
    _wg_go_corpus.import_dump(dumps[0], out, pid)
    return {"msl": str(out), "pid": pid}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--list", action="store_true", help="print every check with its plugin and stems")
    parser.add_argument("check", nargs="?", choices=sorted(CHECKS))
    parser.add_argument("corpus_dir", nargs="?", type=Path)
    parser.add_argument("stem", nargs="?")
    parser.add_argument("rows_json", nargs="?", type=Path)
    parser.add_argument("--export", type=Path, help="the file the plugin's --export wrote (verified too)")
    return parser


def _main_make_msl(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="check_corpus_rows.py --make-msl")
    parser.add_argument("out", type=Path)
    parser.add_argument("corpus_dir", type=Path)
    parser.add_argument("stem")
    options = parser.parse_args(argv)
    try:
        print(json.dumps(make_msl(options.corpus_dir, options.stem, options.out)))
    except BadInput as error:
        print(json.dumps({"ok": False, "detail": str(error)}))
        return EXIT_BAD_INPUT
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--stem-aliases"]:
        print(json.dumps(STEM_ALIASES))
        return EXIT_OK
    if arguments[:1] == ["--make-msl"]:
        return _main_make_msl(arguments[1:])
    parser = build_parser()
    options = parser.parse_args(arguments)
    if options.list:
        print(json.dumps(listing(), indent=1))
        return EXIT_OK
    if None in (options.check, options.corpus_dir, options.stem, options.rows_json):
        parser.error("check, corpus_dir, stem and rows_json are required")
    try:
        result = verdict(options.check, options.corpus_dir, options.stem, load_rows(options.rows_json), options.export)
    except BadInput as error:
        print(json.dumps({"check": options.check, "stem": options.stem, "ok": False, "detail": str(error)}))
        return EXIT_BAD_INPUT
    print(json.dumps(result))
    return EXIT_OK if result["ok"] else EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
