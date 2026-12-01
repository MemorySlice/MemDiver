"""The two data records (layout B): the Linux record and the Windows record, assembled from parts.

* ``files``   a part from a directory of finished files (the redacted Windows set): ``--xz GLOB``
  files are xz-compressed, ``--copy GLOB`` files published as they are, ``--tar NAME=SUBDIR`` a
  deterministic tar of a subdirectory; every published file is checked against the source's own
  ``SHA256SUMS`` when it lists it. Writes ``SHA256SUMS`` and ``SHA256SUMS.decompressed``.
* ``record``  one record from finished parts (``build``'s LiME captures, ``tree`` datasets,
  ``files``): every data file is cloned into ``--out`` (APFS clone where possible, so reused
  bytes keep their sha256) and checked against its part's checksum list; then the record text
  (``README.md``, ``zenodo_record.json``) and both checksum lists are written for the whole record.

The two records cite each other through ``related_identifiers``; their DOIs are unknown before the
upload, so the text carries the placeholders ``<ZENODO_DOI_LINUX>`` and ``<ZENODO_DOI_WINDOWS>`` by
default. Once a record has its DOI, pass it to ``record`` with ``--doi-linux 10.5281/zenodo.<id>`` /
``--doi-windows 10.5281/zenodo.<id>``: the README then links it (``https://doi.org/<doi>``), and
``related_identifiers``, ``notes`` and the fetch commands carry the bare DOI.
Record text never uses the internal validation vocabulary (``BANNED_TERMS``).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from pathlib import Path

import zenodo_patch as zp
import zenodo_tree as zt

DOI_LINUX = "<ZENODO_DOI_LINUX>"
DOI_WINDOWS = "<ZENODO_DOI_WINDOWS>"
PAPER_DOI = "10.1145/3848418"
WGGO = "wireguard-go-lifecycle"
SSH = "ssh-msl-corpus"
TREE_DATASETS = (WGGO, SSH)
WINDOWS_DIR = "win10_x64"
#: Internal validation vocabulary that public record text must not use (STYLE: describe the evidence).
BANNED_TERMS = re.compile(r"(?i)\b(gates?|claims?|proof inputs?|claim rows?|strict run|close-out|wave)\b"
                          r"|\bC-[A-Z]+[0-9]")


DOI_FORM = re.compile(r"10\.\d{4,9}/\S+")


class RecordError(ValueError):
    """A part does not verify or the record text breaks a publication rule."""


def banned_terms(text: str) -> list:
    """Every internal term of ``text`` (empty when the text is publishable)."""
    return sorted({m.group(0) for m in BANNED_TERMS.finditer(text)})


# --------------------------------------------------------------------------- files (a part from a directory)


def resolve_dois(linux=None, windows=None) -> dict:
    """``{"linux": doi, "windows": doi}``: a given DOI must be a bare ``10.<registrant>/<suffix>``."""
    dois = {"linux": linux or DOI_LINUX, "windows": windows or DOI_WINDOWS}
    for kind, given in (("linux", linux), ("windows", windows)):
        if given and not DOI_FORM.fullmatch(given):
            raise RecordError("--doi-%s takes a bare DOI (10.5281/zenodo.<id>), got %r" % (kind, given))
    return dois


def _is_placeholder(doi: str) -> bool:
    return doi in (DOI_LINUX, DOI_WINDOWS)


def doi_markdown(doi: str) -> str:
    """A DOI as a Markdown link; a placeholder stays as it is."""
    return doi if _is_placeholder(doi) else "[%s](https://doi.org/%s)" % (doi, doi)


def doi_html(doi: str) -> str:
    """A DOI as an HTML link; a placeholder stays as it is."""
    return doi if _is_placeholder(doi) else '<a href="https://doi.org/%s">%s</a>' % (doi, doi)


def _matches(rel: str, globs) -> bool:
    return any(fnmatch.fnmatchcase(rel, g) or fnmatch.fnmatchcase(Path(rel).name, g) for g in globs)


def _source_sums(core, source: Path) -> dict:
    """``{relative path: sha256}`` of the source's own ``SHA256SUMS`` (empty when absent)."""
    sums = source / core.SUMS
    if not sums.is_file():
        return {}
    return {name.strip().lstrip("*").removeprefix("./"): digest for digest, name in core.read_sums_lines(sums)}


def _check_source(rel: str, digest: str, listed: dict) -> None:
    if rel in listed and listed[rel] != digest:
        raise RecordError("%s: sha256 %s does not match the source SHA256SUMS (%s)" % (rel, digest, listed[rel]))


def files_build(core, source: Path, out: Path, xz_globs=(), copy_globs=(), tars=(), preset: str = "6",
                pattern=None, log=print) -> dict:
    """Publish the selected top-level files of ``source`` (and ``tars``) into ``out``; checksum maps."""
    source, out = Path(source), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    listed = _source_sums(core, source)
    pattern = pattern if pattern is not None else core.leak_pattern([], [])
    published, decompressed = {}, {}
    for path in sorted(p for p in source.iterdir() if p.is_file()):
        rel = path.name
        if _matches(rel, xz_globs):
            dst = out / (rel + ".xz")
            log("compressing %s (xz -%s) ..." % (rel, preset))
            info = core.xz_compress(path, dst, preset, (), pattern)
            _check_source(rel, info["sha256_after"], listed)
            published[dst.name], decompressed[rel] = info["sha256_published"], info["sha256_after"]
        elif _matches(rel, copy_globs):
            data = path.read_bytes()
            core.check_verbatim(rel, data, pattern)
            (out / rel).write_bytes(data)
            published[rel] = decompressed[rel] = hashlib.sha256(data).hexdigest()
            _check_source(rel, published[rel], listed)
    for name, subdir in tars:
        base = source / subdir
        members = sorted(p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file())
        tarred = zt.tar_file(out / name, base, members)
        for member, digest in tarred["members"].items():
            try:
                _check_source("%s/%s" % (subdir, member), digest, listed)
            except RecordError:
                (out / name).unlink()
                raise
        published[name] = decompressed[name] = tarred["sha256"]
    if not published:
        raise RecordError("files: nothing selected in %s" % source)
    _write_sums(out, published, decompressed)
    return {"published": published, "decompressed": decompressed}


def _write_sums(out: Path, published: dict, decompressed: dict) -> None:
    for fname, digests in (("SHA256SUMS", published), ("SHA256SUMS.decompressed", decompressed)):
        (out / fname).write_text("".join("%s  %s\n" % (d, n) for n, d in sorted(digests.items())))


# --------------------------------------------------------------------------- record (assembly)


def gather_parts(core, out: Path, parts, log=print) -> dict:
    """Clone every data file of every part into ``out`` and verify it; ``{published, decompressed}``."""
    published, decompressed = {}, {}
    for part in map(Path, parts):
        sums = core.read_sums_lines(part / core.SUMS)
        laid = dict((n, d) for d, n in core.read_sums_lines(part / core.SUMS_DECOMPRESSED))
        for digest, name in sums:
            if name in core.RECORD_TEXT:
                continue
            if name in published:
                raise RecordError("%s is in two parts" % name)
            target = out / name
            if part.resolve() != out.resolve():
                target.unlink(missing_ok=True)
                zp.clone_file(part / name, target)
            got = core.sha256_file(target)
            if got != digest:
                raise RecordError("%s: sha256 %s != %s listed by part %s" % (name, got, digest, part.name))
            published[name] = digest
            plain = name[:-3] if name.endswith(".xz") else name
            decompressed[plain] = laid.get(plain, digest if plain == name else None)
            if decompressed[plain] is None:
                raise RecordError("%s: no decompressed sha256 in part %s" % (name, part.name))
        log("part %s: %d file(s)" % (part.name, len([n for _d, n in sums if n not in core.RECORD_TEXT])))
    return {"published": published, "decompressed": decompressed}


def check_record_text(core, name: str, data: bytes, pattern) -> None:
    """Leak check plus the vocabulary rule of public record text."""
    core.check_clean(name, data, pattern)
    bad = banned_terms(data.decode("utf-8"))
    if bad:
        raise RecordError("%s uses internal validation terms: %s" % (name, ", ".join(bad)))


def assemble(core, kind: str, out: Path, parts, version: str, cff: Path, pattern, log=print,
             dois=None) -> dict:
    """Build the ``kind`` record (``linux`` / ``windows``) in ``out`` from finished ``parts``.

    ``dois`` (from ``resolve_dois``) names both records' DOIs; the default keeps the placeholders.
    """
    dois = dois or resolve_dois()
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    got = gather_parts(core, out, parts, log)
    sizes = {n: (out / n).stat().st_size for n in got["published"]}
    authors = core.citation_authors(cff)
    text, meta = KINDS[kind](core, out, sizes, authors, version, dois)
    payload = {"README.md": text.encode(), "zenodo_record.json": (json.dumps(meta, indent=2) + "\n").encode()}
    for name, data in payload.items():
        check_record_text(core, name, data, pattern)
        (out / name).write_bytes(data)
        got["published"][name] = got["decompressed"][name] = core.sha256_file(out / name)
    _write_sums(out, got["published"], got["decompressed"])
    stray = sorted(p.name for p in out.iterdir() if p.name not in got["published"]
                   and p.name not in (core.SUMS, core.SUMS_DECOMPRESSED))
    return {"files": len(got["published"]) + 2, "bytes": sum((out / n).stat().st_size for n in got["published"]),
            "stray": stray}


# --------------------------------------------------------------------------- shared metadata


def _related(core, companion: str) -> list:
    return [
        {"relation": "isSupplementTo", "identifier": core.REPO_URL, "resource_type": "software", "scheme": "url"},
        {"relation": "references", "identifier": PAPER_DOI, "resource_type": "publication-article",
         "scheme": "doi"},
        {"relation": "references", "identifier": companion, "resource_type": "dataset", "scheme": "doi"},
    ]


def _file_lines(core, sizes: dict, prefix: str) -> list:
    return ["- `%s` (%s)" % (n, core.human(sizes[n])) for n in sorted(sizes) if n.startswith(prefix)]


def _units(sizes: dict, dataset: str) -> list:
    pre, suf = dataset + ".", ".tar.xz"
    return [n[len(pre):-len(suf)] for n in sorted(sizes) if n.startswith(pre) and n.endswith(suf)]


# --------------------------------------------------------------------------- Linux record


def _lime_stems(core, sizes: dict) -> list:
    return core.ordered_stems([n[:-len(".meta.json")] for n in sizes if n.endswith(".meta.json")])


def wggo_section(core, sizes: dict) -> list:
    if not _units(sizes, WGGO):
        return []
    return [
        "## wireguard-go key-lifecycle runs",
        "",
        "Five runs of a userspace WireGuard tunnel (wireguard-go 0.0.20250522, linux/arm64, non-PIE binary, "
        "one run with a preshared key) between an initiator and a responder process. In each run Delve took "
        "14 flat process images per role (seven lifecycle phases, before and after each: handshake start, "
        "keys installed, active, rekey start, rekey complete, session close, cleanup), so the record holds "
        "140 dumps of 75,616,256 bytes each.",
        "",
        "One `%s.<run>.tar.xz` per run. Per role (`initiator/`, `responder/`) a run holds:" % WGGO,
        "",
        "| Path | Content |",
        "|---|---|",
        "| `dumps/<stamp>_<pre|post>_<phase>.dump` | flat process image; file offsets map to virtual addresses "
        "through the sidecar |",
        "| `dumps/<...>.dump.maps.txt` | mapping sidecar: `file_offset start end perms path` per mapping |",
        "| residency report (`lldb_results/residency_wireguard-go-<role>.json` or the run root's "
        "`residency_<role>.json`) | per secret: role tag, length, epoch, the first 16 hex digits of the "
        "SHA-256 of the key bytes, and per dump whether and where the key is resident |",
        "| `lldb_results/events_wireguard-go-<role>.jsonl` | rig events: key derivations, dumps, target PID |",
        "| `lldb_results/verify_*.json`, `crosscheck_<role>.txt` | the rig's own verifier and TShark cross-check |",
        "",
        "Each run also has `PROVENANCE.md` and a regenerated `SHA256SUMS` over its published files. Packet "
        "captures, keylogs, the preshared-key ground truth and the run log are not published: they hold key "
        "material. The residency reports identify every key by its SHA-256 prefix instead, which is how "
        "MemDiver scores a recovered key without the key bytes.",
        "",
        "Redaction: in three runs (`copyfate1`, `copyfate2`, `psk`) each dump held, in the Go heap, a "
        "remnant of the process's `/proc/self/mountinfo` whose host-side bind-mount root named the capture "
        "host's account and directory layout. That field was overwritten with a filler of the same length "
        "(two ranges, about 220 bytes, per dump; 84 dumps). No key byte is inside a redacted range, and "
        "every file keeps its length.",
        "",
    ] + _file_lines(core, sizes, WGGO + ".") + [""]


SSH_SESSIONS = (
    ("S_go", "golang.org/x/crypto/ssh v0.31.0 (Go 1.22.12) client", "chacha20-poly1305"),
    ("S_go_aes", "golang.org/x/crypto/ssh v0.31.0 client", "aes128-gcm"),
    ("S_libssh", "libssh 0.10.6 client", "aes256-ctr + hmac-sha2-256"),
    ("S_libssh_r1 ... S_libssh_r5", "libssh 0.10.6 client, five further sessions", "aes256-ctr + hmac-sha2-256"),
    ("S_paramiko", "Paramiko 5.1.0 client and server", "aes128-ctr + hmac-sha2-256"),
    ("S_wolfssh", "wolfSSH 1.4.20 (wolfSSL 5.7.6) client", "aes256-ctr + hmac-sha2-256"),
)


def ssh_section(core, sizes: dict) -> list:
    if not _units(sizes, SSH):
        return []
    rows = ["| `%s` | %s | %s |" % row for row in SSH_SESSIONS]
    return [
        "## SSH session slices (`.msl`)",
        "",
        "One SSH connection per session, each in its own Docker container (linux/arm64), captured with "
        "memslicer into a full `.msl` slice and a small one (heap and stack only). Each session carries "
        "`gt.json`: implementation, version, role, PID, negotiated algorithms, the shared secret K, the "
        "exchange hash H, the session id and the derived keys A to F, recorded by key-derivation hooks in "
        "the implementation or its peer. These are keys of throw-away test sessions. The five "
        "`S_libssh_r1` to `S_libssh_r5` sessions repeat one client and cipher, for discovering the key "
        "slot over several slices without being given the key.",
        "",
        "| Session | Implementation | Cipher / MAC |",
        "|---|---|---|",
    ] + rows + [
        "",
        "One `%s.<session>.tar.xz` per session, plus `%s.rig.tar.xz` with the Dockerfiles, clients and "
        "scripts that produced them. Packet captures are not published." % (SSH, SSH),
        "",
    ] + _file_lines(core, sizes, SSH + ".") + [""]


def linux_usage(core, doi_linux: str = DOI_LINUX) -> list:
    return [
        "## Use with MemDiver",
        "",
        "```sh",
        "# Fetch this record, verify it, lay it out and run the Volatility 3 checks",
        "git clone %s && cd MemDiver" % core.REPO_URL,
        "make validate CORPUS_FETCH=1 CORPUS_RECORD=%s CORPUS_DIR=/path/to/corpus" % doi_linux,
        "# Same, from a local copy of the record",
        "make validate CORPUS_FETCH=1 CORPUS_MIRROR=/path/to/record CORPUS_DIR=/path/to/corpus",
        "```",
        "",
        "`scripts/fetch_reference_corpus.py` verifies `SHA256SUMS`, decompresses the `.xz` files, checks "
        "each result against `SHA256SUMS.decompressed`, unpacks the run and session tarballs into "
        "`%s/` and `%s/` and prints the `export` lines: `MEMDIVER_SECRETS_CORPUS` and "
        "`MEMDIVER_TRAFFIC_CORPUS` (the LiME captures), `MEMDIVER_WG_GO_CORPUS` and "
        "`MEMDIVER_SSH_CORPUS`. The layout needs about 47 GB; a download needs about 20 GB more until the layout ends." % (WGGO, SSH),
        "",
    ]


def linux_record(core, out: Path, sizes: dict, authors, version: str, dois=None):
    dois = dois or resolve_dois()
    stems = _lime_stems(core, sizes)
    redactions = {s: json.loads((out / (s + ".meta.json")).read_text()).get("redactions", []) for s in stems}
    sections = wggo_section(core, sizes) + ssh_section(core, sizes)
    text = core.readme(stems, sizes, redactions, authors, extra={
        "title": "# MemDiver Linux reference memory captures and synthesis datasets",
        "after_intro": [
            "The record also holds two userspace datasets: 140 wireguard-go process dumps from five "
            "key-lifecycle runs, and SSH session slices (`.msl`) of four SSH implementations.",
            "",
            "Companion record: the Windows 10 x64 memory image and `ssh.exe` minidumps (%s)." % doi_markdown(dois["windows"]),
            "",
        ],
        "before_usage": sections,
        "usage": linux_usage(core, dois["linux"]),
    })
    paragraph = (
        "<p>The record also holds two userspace datasets. wireguard-go key-lifecycle runs: 140 Delve process "
        "dumps (five runs, two roles, seven phases before and after) with mapping sidecars and per-key "
        "residency reports that identify each key by a SHA-256 prefix; no packet captures, keylogs or "
        "preshared keys. SSH session slices: <code>.msl</code> slices of Go x/crypto/ssh, libssh (six "
        "sessions), Paramiko and wolfSSH test connections with the derived session keys of each.</p>"
        "<p>Companion record: Windows 10 x64 memory image and ssh.exe minidumps (%s).</p>") % doi_html(dois["windows"])
    meta = core.record_metadata(authors, version, len(stems), stems, extra_paragraphs=paragraph)
    meta["title"] = ("MemDiver Linux reference memory captures and synthesis datasets "
                     "(Volatility 3 plugin validation data)")
    meta["keywords"] = meta["keywords"] + ["wireguard-go", "Memory Slice", "libssh", "Paramiko", "wolfSSH"]
    meta["related_identifiers"] = _related(core, dois["windows"])
    meta["notes"] = "Software DOI: %s. Companion Windows record: %s." % (core.DOI_TODO, dois["windows"])
    return text, meta


# --------------------------------------------------------------------------- Windows record


WINDOWS_FILES = (
    ("win10_x64.raw.xz", "the full physical memory, raw (winpmem; file offset = physical address)"),
    ("ssh_session*_pid*.DMP.xz", "full-memory minidumps (`MiniDumpWriteDump`, type 0x1826) of the four `ssh.exe` client processes"),
    ("symbols.tar", "Volatility 3 symbol table of the kernel (`windows/ntkrnlmp.pdb/<GUID>-1.json.xz`)"),
    ("REDACTION.md", "what was overwritten before publication, per category and file (no values)"),
)


def windows_record(core, _out: Path, sizes: dict, authors, version: str, dois=None):
    dois = dois or resolve_dois()
    rows = ["| `%s` | %s |" % row for row in WINDOWS_FILES]
    text = "\n".join([
        "# MemDiver Windows 10 x64 memory image and ssh.exe minidumps",
        "",
        "One raw full-memory image of a Windows 10 22H2 x64 system and four full-memory minidumps of the "
        "OpenSSH for Windows 9.5p1 `ssh.exe` clients that were running in it, each connected to a "
        "throw-away test server with `chacha20-poly1305@openssh.com`. The data checks the Windows paths of "
        "the MemDiver Volatility 3 plugins (NT heap with an active low-fragmentation heap).",
        "",
        "No keylog was captured. Each session key is recovered and proven from memory alone (an encrypted "
        "packet left in the process memory authenticates under it); MemDiver's "
        "test suite pins each proven key by its SHA-256, never by its bytes.",
        "",
        "Authors: " + "; ".join("%s %s" % (g, f) for f, g, _o in authors) + ".",
        "",
        "Companion record: the Linux reference captures and synthesis datasets (%s)." % doi_markdown(dois["linux"]),
        "",
        "## Files",
        "",
        "| File | Content |",
        "|---|---|",
    ] + rows + [""] + ["- `%s` (%s)" % (n, core.human(sizes[n])) for n in sorted(sizes)] + [
        "",
        "`SHA256SUMS` covers every published file; `SHA256SUMS.decompressed` gives the sha256 of each "
        "file after decompression.",
        "",
        "## Use with MemDiver",
        "",
        "```sh",
        "# Fetch this record, verify it and lay it out under /path/to/corpus/windows/%s/" % WINDOWS_DIR,
        "python scripts/fetch_reference_corpus.py --windows-record %s --target /path/to/corpus" % dois["windows"],
        "# Same, from a local copy of the record",
        "python scripts/fetch_reference_corpus.py --windows-mirror /path/to/record --target /path/to/corpus",
        "```",
        "",
        "The fetch decompresses the image and the minidumps into `windows/%s/`, unpacks `symbols.tar` into "
        "`windows/%s/symbols/` and prints `export MEMDIVER_WINDOWS_CORPUS=...` and "
        "`export MEMDIVER_WINDOWS_IMAGE=...`. The layout needs about 36 GB; a download needs about 8 GB more until the layout ends." % (WINDOWS_DIR, WINDOWS_DIR),
        "",
        "## Redaction",
        "",
        "Identity strings (computer name, domain, addresses, SIDs, account names), lsass credential "
        "material, the sshd host private keys and Microsoft account tokens were overwritten in place with "
        "fillers of the same length, so no offset or structure moves. The `ssh.exe` session keys and "
        "their cipher state are byte-identical to the capture. `REDACTION.md` lists the categories and counts per file.",
        "",
        "## Licence",
        "",
        "Data: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). "
        "The MemDiver software is Apache-2.0 (%s)." % core.REPO_URL,
        "",
        "Software DOI: " + core.DOI_TODO + ".",
        "",
    ])
    meta = {
        "upload_type": "dataset",
        "title": "MemDiver Windows 10 x64 memory image and ssh.exe minidumps (redacted)",
        "creators": core.zenodo_creators(authors),
        "description": (
            "<p>One raw full-memory image of a Windows 10 22H2 x64 system and four full-memory minidumps of "
            "the OpenSSH for Windows <code>ssh.exe</code> clients running in it "
            "(<code>chacha20-poly1305@openssh.com</code> test sessions), with the Volatility 3 symbol table "
            "of the kernel. No keylog was captured: the session keys are recovered and proven from memory "
            "alone. The data checks the Windows paths of the MemDiver Volatility 3 plugins.</p>"
            "<p>Identity strings, credential material, host private keys and account tokens were "
            "overwritten with same-length fillers before publication (<code>REDACTION.md</code>); the "
            "session keys and their cipher state are byte-identical to the capture.</p>"
            "<p>Companion record: Linux reference memory captures and synthesis datasets (%s).</p>")
        % doi_html(dois["linux"]),
        "access_right": "open",
        "license": "cc-by-4.0",
        "keywords": ["memory forensics", "Volatility 3", "Windows", "minidump", "OpenSSH", "ssh.exe",
                     "ChaCha20-Poly1305", "NT heap", "key recovery"],
        "related_identifiers": _related(core, dois["linux"]),
        "version": version,
        "notes": "Software DOI: %s. Companion Linux record: %s." % (core.DOI_TODO, dois["linux"]),
    }
    return text, meta


KINDS = {"linux": linux_record, "windows": windows_record}


# --------------------------------------------------------------------------- commands


def _parse_tars(items) -> list:
    out = []
    for item in items or []:
        name, sep, subdir = item.partition("=")
        if not sep or not name or not subdir:
            raise RecordError("--tar takes NAME=SUBDIR, got %r" % item)
        out.append((name, subdir))
    return out


def _pattern(core, args):
    host_paths = args.host_path if args.host_path is not None else [str(Path.home())]
    return core.leak_pattern(core.read_word_files(args.redact_file), host_paths)


def cmd_files(core, args) -> int:
    res = files_build(core, Path(args.source), Path(args.out), args.xz, args.copy, _parse_tars(args.tar),
                      args.xz_preset, _pattern(core, args))
    for name, digest in sorted(res["published"].items()):
        print("%s  %s" % (digest, name))
    return 0


def cmd_record(core, args) -> int:
    repo = Path(core.__file__).resolve().parents[2]
    dois = resolve_dois(args.doi_linux, args.doi_windows)
    res = assemble(core, args.kind, Path(args.out), args.part, args.version, repo / "CITATION.cff",
                   _pattern(core, args), dois=dois)
    print("record %s: %d file(s), %d bytes%s" % (args.kind, res["files"], res["bytes"],
                                                 "; STRAY %s" % res["stray"] if res["stray"] else ""))
    return 2 if res["stray"] else 0


def add_parsers(sub) -> None:
    for name, helptext in (("files", "a record part from a directory of finished files"),
                           ("record", "assemble one record (linux / windows) from finished parts")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--out", required=True)
        p.add_argument("--redact-file", action="append", default=[], metavar="FILE",
                       help="private file of withheld words, one per line (never printed)")
        p.add_argument("--host-path", action="append", default=None, metavar="PATH")
        if name == "files":
            p.add_argument("--source", required=True)
            p.add_argument("--xz", action="append", default=[], metavar="GLOB")
            p.add_argument("--copy", action="append", default=[], metavar="GLOB")
            p.add_argument("--tar", action="append", default=[], metavar="NAME=SUBDIR")
            p.add_argument("--xz-preset", default="6")
        else:
            p.add_argument("--kind", choices=sorted(KINDS), required=True)
            p.add_argument("--part", action="append", required=True, metavar="DIR")
            p.add_argument("--version", default="1.0")
            for kind in ("linux", "windows"):
                p.add_argument("--doi-" + kind, default=None, metavar="DOI",
                               help="the %s record's DOI (10.5281/zenodo.<id>); default: the placeholder %s"
                                    % (kind, DOI_LINUX if kind == "linux" else DOI_WINDOWS))


HANDLERS = {"files": cmd_files, "record": cmd_record}
