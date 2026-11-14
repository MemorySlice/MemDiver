#!/usr/bin/env python3
"""Build the public Zenodo DATA record of the x86 secrets captures (stdlib only).

For every published capture stem this writes, into ``--out``:

* ``<stem>.lime.xz``            the LiME image (xz, multi-threaded)
* ``<stem>.isf.json.xz``        the dwarf2json symbol table
* ``<stem>.containers.tar.xz``  the encrypted containers, when the capture has them (v2b)
* ``<stem>.meta.json``          acquisition metadata, sanitised (see below)
* ``<stem>.secrets.json``       the planted-secret ground truth (``memdiver-secrets-gt/1``)
* ``<stem>.secrets.tar.gz``     the guest-side artefacts the ground truth was taken from
* ``<stem>.ps_at_dump.txt`` / ``<stem>.vol3_pslist.txt``

plus ``SHA256SUMS`` (over every published file), ``SHA256SUMS.decompressed`` (the sha256 of
each file as ``scripts/fetch_contest_corpus.py`` lays it out), ``README.md`` and
``zenodo_record.json`` (record metadata for the Zenodo deposit form / API).

Sanitisation, applied to the published COPY only (the originals are never written):

* every published file is checked for the ``--redact`` words (case-insensitive, also UTF-16LE)
  and for host paths (``--host-path``, default: ``$HOME``); a hit in a file without a rewrite
  rule aborts the build;
* ``meta.json``: every ``*_path`` field becomes the bare published file name;
* images: each ``--redact`` word is overwritten in place by a SAME-LENGTH filler, so no offset
  moves; the offsets go into the published ``meta.json`` (``redactions``) together with the
  sha256 of the image as acquired, and ``dump_sha256`` becomes the published image's sha256.

* a redaction may never touch a byte the gate reads: when the sidecar records the physical
  frames of planted secrets (``siblings[].frames[].pfn``) or of patched code (``patched_code[]``:
  ``pfn`` / ``page_cache_pfn`` of each record and of each of its ``sites``), those pages are
  mapped to LiME file offsets and a redaction inside one aborts the build.

Example (the contest submission folder lives outside the repository)::

    python tools/vol3_capture/package_zenodo.py \\
        --corpus "$MEMDIVER_SECRETS_CORPUS" --out ../vol3contest/zenodo --redact <word>

``--append --stem <stem>`` adds one capture to a finished record without touching the others:
their files and checksum lines stay byte-identical, the new lines are appended, and README.md /
zenodo_record.json are regenerated over all captures::

    python tools/vol3_capture/package_zenodo.py --corpus "$MEMDIVER_SECRETS_CORPUS" \\
        --out ../vol3contest/zenodo --append --stem <new stem> --redact <word>

``--check-only DIR`` re-runs the leak check READ-ONLY over a finished record: every file is
streamed (``.xz`` and ``.gz`` decompressed) through the same pattern; nothing is written.
"""

import argparse
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

PUBLISHED_STEMS = (
    "ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-la57_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic",
    "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic",
)
STEM_NOTES = {
    PUBLISHED_STEMS[0]: "capture v1, 4-level paging. Needed for the eCryptfs tag-3 claim (C-EC2): "
                        "the eCryptfs lower page 0 is resident only in v1.",
    PUBLISHED_STEMS[1]: "capture v1, 5-level paging (LA57) twin of the 4-level capture (C-LA57).",
    PUBLISHED_STEMS[2]: "capture v2b, 4-level paging: superset of v2 (LUKS2 volume key linked into the "
                        "keyring, fscrypt v1 logon key, libssh Tier A session, encrypted containers "
                        "for the mount proof) plus sibling process groups (dropbear, OpenSSH, gocryptfs) "
                        "and their physical frames.",
    PUBLISHED_STEMS[3]: "capture v2c, 5-level paging (LA57): the v2b secret set and sibling process groups "
                        "(with their physical frames) plus four process-lineage edge cases "
                        "(`lineage_cases[]` L1-L4: ASLR-off unrelated, ASLR-off forked, reparented forked, "
                        "reparented unrelated; nine processes of one binary, where ppid and address-space "
                        "layout point the wrong way) for the sibling-lineage claim (C-SIB2).",
    PUBLISHED_STEMS[4]: "capture v2d, 4-level paging (same kernel and symbol table as v2): code-patch "
                        "ground truth (`patched_code[]`) and AES-192-XTS dm-crypt volumes "
                        "(`gt_luks2_x192`: LUKS2; `gt_plain_x192`: plain dm-crypt), next to the LUKS1, "
                        "LUKS2 and VeraCrypt volumes.",
    PUBLISHED_STEMS[5]: "capture v2e, 4-level paging (same kernel and symbol table as v2): Serpent and "
                        "Twofish dm-crypt volumes (`gt_luks2_serpent`, `gt_luks2_twofish`: LUKS2 with the "
                        "kernel keyring; `gt_plain_serpent_cbc`: plain serpent-cbc-essiv) and a VeraCrypt "
                        "AES-Twofish-Serpent cascade (`gt_vc_cascade`, `_1`, `_2`: three stacked dm-crypt "
                        "devices) for C-DM6, next to the LUKS1, LUKS2 and VeraCrypt volumes.",
}
COMPRESSED = (".lime", ".isf.json", ".containers.tar")
OPTIONAL = (".containers.tar", ".vol3_pslist.txt")
VERBATIM = (".secrets.json", ".secrets.tar.gz", ".ps_at_dump.txt", ".vol3_pslist.txt")
REQUIRED = (".lime", ".isf.json", ".meta.json", ".secrets.json", ".secrets.tar.gz", ".ps_at_dump.txt")
FILLER = b"redacted"
PAGE = 4096
LIME_MAGIC = 0x4C694D45
LIME_HEADER = struct.Struct("<IIQQ8x")
CHUNK = 64 << 20
REPO_URL = "https://github.com/MemorySlice/MemDiver"
GT_SCHEMA_URL = REPO_URL + "/blob/main/tools/vol3_capture/README.md#sidecar-schema-memdiver-secrets-gt1"
DOI_TODO = "TODO: maintainer fills in the DOI after upload"
SUMS, SUMS_DECOMPRESSED = "SHA256SUMS", "SHA256SUMS.decompressed"
RECORD_TEXT = ("README.md", "zenodo_record.json")
COUNT_WORDS = ("Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine")


class LeakError(RuntimeError):
    """A published file would carry a withheld word or a host path."""


# --------------------------------------------------------------------------- sanitising


def variants(word: str) -> list:
    """The byte spellings of ``word`` that are redacted: lower/Title/UPPER, ASCII and UTF-16LE."""
    out = []
    for spelled in dict.fromkeys((word.lower(), word.title(), word.upper())):
        for enc in ("ascii", "utf-16-le"):
            out.append(spelled.encode(enc))
    return out


def filler_for(token: bytes) -> bytes:
    """A same-length replacement for ``token`` (UTF-16 tokens get a UTF-16 filler)."""
    if len(token) > 1 and token[1:2] == b"\x00":
        text = (FILLER.decode() * (len(token) // 2 // len(FILLER) + 1))[:len(token) // 2]
        return text.encode("utf-16-le")
    return (FILLER * (len(token) // len(FILLER) + 1))[:len(token)]


def leak_pattern(words, host_paths) -> re.Pattern:
    """Case-insensitive bytes regex for every withheld word (ASCII + UTF-16LE) and host path."""
    alts = []
    for word in words:
        alts.append(re.escape(word.encode()))
        alts.append(b"\\x00".join(re.escape(bytes([c])) for c in word.encode()))
    alts.extend(re.escape(p.encode()) for p in host_paths)
    return re.compile(b"(?i)(" + b"|".join(alts) + b")") if alts else re.compile(b"(?!)")


def max_match_len(pattern: re.Pattern) -> int:
    """Longest byte span ``pattern`` can match (its needles are literals, so this is finite)."""
    try:
        from re import _parser as parser          # Python 3.11+
    except ImportError:                           # pragma: no cover - older Pythons
        import sre_parse as parser
    return parser.parse(pattern.pattern, pattern.flags).getwidth()[1]


def check_clean(name: str, data: bytes, pattern: re.Pattern) -> None:
    hit = pattern.search(data)
    if hit:
        raise LeakError("%s: withheld word or host path at byte %d (%r)" % (name, hit.start(), hit.group(0)))


def sanitise_meta(meta: dict, stem: str) -> dict:
    """Published copy of ``meta.json``: every ``*_path`` is the bare file name a fetch lays out."""
    out = dict(meta)
    for key, value in meta.items():
        if key.endswith("_path") and isinstance(value, str) and value:
            out[key] = Path(value).name
    out["vm_name"] = stem
    return out


def overlap_keep(tokens, pattern: re.Pattern) -> int:
    """Bytes carried between chunks: one less than the longest token or pattern match.

    Any match that STARTS in the emitted part of a buffer then ends inside that buffer, so a
    needle straddling a chunk boundary is seen whole exactly once (as a hit starting before
    ``emit``) instead of being emitted half-unseen.
    """
    longest = max([len(t) for t in tokens] + [max_match_len(pattern), 1])
    return max(longest - 1, 64)


def _check_protected(offset: int, length: int, protected) -> None:
    for start, size in protected:
        if offset < start + size and start < offset + length:
            raise LeakError("redaction at byte %d (+%d) overlaps a protected range %d (+%d) that the gate "
                            "reads: refusing to alter it" % (offset, length, start, size))


def overlapping_windows(src, keep: int, chunk: int = CHUNK):
    """Read ``src`` in chunks; yield ``(block, buf, base, emit, final)`` per chunk.

    ``buf`` (a bytearray) is the ``keep``-byte carry of the previous window plus ``block``,
    ``base`` the absolute offset of ``buf[0]`` and ``buf[:emit]`` the part that is final (the
    rest is carried into the next window, so a needle up to ``keep + 1`` bytes long that starts
    before ``emit`` lies whole inside ``buf``). A consumer may overwrite bytes of ``buf`` in place
    (same length): the carry is taken AFTER the yield, so it sees the rewrite.
    """
    carry, base = bytearray(), 0
    while True:
        block = src.read(chunk)
        buf = carry + block
        final = not block
        emit = len(buf) if final else max(0, len(buf) - keep)
        yield block, buf, base, emit, final
        if final:
            return
        carry, base = buf[emit:], base + emit


def redact_stream(src, sink, tokens, pattern: re.Pattern, chunk: int = CHUNK, protected=()) -> dict:
    """Copy ``src`` to ``sink`` with every token overwritten in place; return offsets + sha256s.

    Matches across chunk boundaries are caught by carrying ``overlap_keep`` bytes (the longest
    token or leak-pattern match, minus one). After the rewrite each emitted byte range is checked
    against ``pattern``; a residue raises LeakError. ``protected`` is an iterable of absolute
    ``(offset, length)`` ranges that must stay byte-identical: a redaction overlapping one raises
    LeakError.
    """
    protected = sorted(protected)
    before, after = hashlib.sha256(), hashlib.sha256()
    offsets, size = [], 0
    for block, buf, base, emit, final in overlapping_windows(src, overlap_keep(tokens, pattern), chunk):
        before.update(block)
        for token in tokens:
            start = 0
            while True:
                at = buf.find(token, start)
                if at < 0:
                    break
                _check_protected(base + at, len(token), protected)
                buf[at:at + len(token)] = filler_for(token)
                offsets.append({"offset": base + at, "length": len(token)})
                start = at + len(token)
        hit = pattern.search(buf)
        if hit and (final or hit.start() < emit):
            raise LeakError("image: residue after redaction at byte %d (%r)"
                            % (base + hit.start(), bytes(hit.group(0))))
        with memoryview(buf)[:emit] as out:
            after.update(out)
            sink.write(out)
        size = base + emit
    offsets.sort(key=lambda r: r["offset"])
    return {"redactions": offsets, "sha256_before": before.hexdigest(), "sha256_after": after.hexdigest(),
            "size": size}


# --------------------------------------------------------------------------- writing


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def scan_stream(src, pattern: re.Pattern, chunk: int = CHUNK, limit: int = 20) -> dict:
    """Read-only leak scan of a stream with the same chunk overlap as ``redact_stream``.

    Returns ``{"size", "hits": [(offset, matched bytes)]}`` (at most ``limit`` hits; each match
    reported once, by its start offset).
    """
    hits, size = [], 0
    for _block, buf, base, emit, _final in overlapping_windows(src, overlap_keep((), pattern), chunk):
        for hit in pattern.finditer(buf):
            if hit.start() >= emit:
                break
            if len(hits) < limit:
                hits.append((base + hit.start(), bytes(hit.group(0))))
        size = base + emit
    return {"size": size, "hits": hits}


def _open_published(path: Path):
    if path.name.endswith(".xz"):
        return lzma.open(path, "rb")
    if path.name.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def check_only(record: Path, pattern: re.Pattern, log=print) -> dict:
    """Leak-check every file of a finished record READ-ONLY: ``{name: hits}`` of dirty files.

    ``.xz`` / ``.gz`` files are scanned both as published (compressed) and decompressed.
    """
    dirty = {}
    for path in sorted(p for p in Path(record).iterdir() if p.is_file()):
        started = time.monotonic()
        with open(path, "rb") as raw:
            hits = scan_stream(raw, pattern)["hits"]
        size = None
        if path.name.endswith((".xz", ".gz")):
            with _open_published(path) as stream:
                inner = scan_stream(stream, pattern)
            hits += [("decompressed@%d" % off, text) for off, text in inner["hits"]]
            size = inner["size"]
        log("%-72s %s%s (%.1f s)" % (path.name, "LEAK %d hit(s)" % len(hits) if hits else "clean",
                                     "" if size is None else ", %d bytes decompressed" % size,
                                     time.monotonic() - started))
        if hits:
            dirty[path.name] = hits
    return dirty


# --------------------------------------------------------------------------- protected ranges


def lime_ranges(path: Path) -> list:
    """``[(phys_start, phys_end_inclusive, file_offset_of_data)]`` from the LiME range headers."""
    ranges, size = [], Path(path).stat().st_size
    with open(path, "rb") as f:
        pos = 0
        while pos < size:
            f.seek(pos)
            header = f.read(LIME_HEADER.size)
            if len(header) < LIME_HEADER.size:
                raise ValueError("%s: truncated LiME header at %d" % (path, pos))
            magic, _version, start, end = LIME_HEADER.unpack(header)
            if magic != LIME_MAGIC or end < start:
                raise ValueError("%s: not a LiME range header at %d" % (path, pos))
            ranges.append((start, end, pos + LIME_HEADER.size))
            pos += LIME_HEADER.size + end - start + 1
    return ranges


def phys_to_file(ranges, phys: int):
    """File offset of physical address ``phys`` in a LiME image, or None (not captured)."""
    for start, end, data in ranges:
        if start <= phys <= end:
            return data + phys - start
    return None


def sidecar_frames(sidecar: dict) -> list:
    """Physical page numbers of planted secrets the sidecar records (``siblings[].frames[].pfn``)."""
    pfns = set()
    for sibling in sidecar.get("siblings") or []:
        for frame in sibling.get("frames") or []:
            if isinstance(frame.get("pfn"), int):
                pfns.add(frame["pfn"])
    return sorted(pfns)


def _int_pfns(record: dict) -> set:
    """The integer ``pfn`` / ``page_cache_pfn`` of one sidecar record (absent or None skipped)."""
    return {record[k] for k in ("pfn", "page_cache_pfn") if isinstance(record.get(k), int)}


def patched_code_pages(sidecar: dict) -> list:
    """Physical page numbers of the code-patch ground truth (``patched_code[]``): each record's
    ``pfn`` / ``page_cache_pfn`` and those of every one of its ``sites`` (deduplicated)."""
    pfns = set()
    for record in sidecar.get("patched_code") or []:
        pfns |= _int_pfns(record)
        for site in (record.get("sites") or {}).values():
            if isinstance(site, dict):
                pfns |= _int_pfns(site)
    return sorted(pfns)


def protected_pfns(sidecar: dict) -> list:
    """Every physical page the gate reads: secret frames plus code-patch pages (deduplicated)."""
    return sorted(set(sidecar_frames(sidecar)) | set(patched_code_pages(sidecar)))


def protected_ranges(sidecar: dict, image: Path) -> list:
    """LiME file ranges ``(offset, PAGE)`` of every protected page the sidecar names (whole pages).

    Only physical frames can be mapped to file offsets; the sidecar's VAs (kernel keys, process
    secrets without a frame) cannot, so they are not protected here.
    """
    pfns = protected_pfns(sidecar)
    if not pfns:
        return []
    ranges = lime_ranges(image)
    out = []
    for pfn in pfns:
        offset = phys_to_file(ranges, pfn * PAGE)
        if offset is not None:
            out.append((offset, PAGE))
    return out


def xz_compress(src: Path, dst: Path, preset: str, tokens, pattern, protected=()) -> dict:
    """``xz -T0 -<preset>`` of ``src`` (redacting tokens on the way) into ``dst`` atomically."""
    tmp = dst.with_name(dst.name + ".part")
    started = time.monotonic()
    with open(src, "rb") as fin, open(tmp, "wb") as fout:
        proc = subprocess.Popen(["xz", "-T0", "-" + preset, "-c"], stdin=subprocess.PIPE, stdout=fout)
        try:
            info = redact_stream(fin, proc.stdin, tokens, pattern, protected=protected)
        except BaseException:
            proc.kill()
            proc.wait()
            tmp.unlink(missing_ok=True)
            raise
        proc.stdin.close()
        if proc.wait() != 0:
            tmp.unlink(missing_ok=True)
            raise RuntimeError("xz failed on %s (rc %d)" % (src, proc.returncode))
    tmp.replace(dst)
    info["seconds"] = round(time.monotonic() - started, 1)
    return info


def plan(corpus: Path, stem: str) -> dict:
    """``{ext: source path}`` of one stem; raises if a required file is missing."""
    files = {ext: corpus / (stem + ext) for ext in REQUIRED + OPTIONAL}
    missing = [str(files[e]) for e in REQUIRED if not files[e].is_file()]
    if missing:
        raise FileNotFoundError("capture %s incomplete: %s" % (stem, ", ".join(missing)))
    return {ext: p for ext, p in files.items() if p.is_file()}


def package_stem(corpus: Path, out: Path, stem: str, preset: str, tokens, pattern, log) -> dict:
    """Publish one stem; returns ``{published name: decompressed name}`` and per-file stats."""
    files = plan(corpus, stem)
    small = {ext: files[ext].read_bytes() for ext in VERBATIM + (".meta.json",) if ext in files}
    for ext, data in small.items():
        if ext != ".meta.json":
            check_clean(stem + ext, data, pattern)
        if ext.endswith(".gz"):      # the compressed bytes alone would hide a leak
            try:
                inner = gzip.decompress(data)
            except (OSError, EOFError) as exc:
                raise LeakError("%s%s cannot be decompressed for the leak check: %s" % (stem, ext, exc))
            check_clean(stem + ext + " (decompressed)", inner, pattern)
    protected = protected_ranges(json.loads(small[".secrets.json"]), files[".lime"]) \
        if tokens else []
    if protected:
        log("  %d secret / patched-code page(s) of %s protected from redaction" % (len(protected), stem))
    published, stats, image = {}, {}, None
    for ext in COMPRESSED:
        if ext not in files:
            continue
        dst = out / (stem + ext + ".xz")
        log("compressing %s (xz -%s) ..." % (files[ext].name, preset))
        info = xz_compress(files[ext], dst, preset, tokens if ext == ".lime" else (), pattern,
                           protected if ext == ".lime" else ())
        if ext != ".lime" and info["redactions"]:
            raise LeakError("%s%s holds a withheld word" % (stem, ext))
        stats[dst.name] = {"seconds": info["seconds"], "input_bytes": info["size"],
                           "sha256_decompressed": info["sha256_after"]}
        published[dst.name] = stem + ext
        if ext == ".lime":
            image = info
        log("  %s: %d -> %d bytes in %.1f s" % (dst.name, info["size"], dst.stat().st_size, info["seconds"]))
    for ext, data in small.items():
        if ext == ".meta.json":
            meta = sanitise_meta(json.loads(data), stem)
            if image is not None:
                meta["dump_sha256_as_acquired"] = image["sha256_before"]
                meta["dump_sha256"] = image["sha256_after"]
                meta["redactions"] = image["redactions"]
            data = (json.dumps(meta, indent=2) + "\n").encode()
            check_clean(stem + ext, data, pattern)
        (out / (stem + ext)).write_bytes(data)
        published[stem + ext] = stem + ext
    return {"published": published, "stats": stats, "redactions": image["redactions"] if image else []}


# --------------------------------------------------------------------------- record text


def citation_authors(cff: Path) -> list:
    """``[(family, given, orcid or None)]`` of the top-level ``authors:`` list of CITATION.cff."""
    authors, current, inside = [], None, False
    for line in cff.read_text().splitlines():
        if line.startswith("authors:"):
            inside = True
            continue
        if inside and line and not line.startswith(" "):
            break
        if not inside:
            continue
        m = re.match(r"\s*(-\s*)?(family-names|given-names|orcid):\s*\"?([^\"]+)\"?\s*$", line)
        if not m:
            continue
        if m.group(1) or current is None:
            current = {}
            authors.append(current)
        current[m.group(2)] = m.group(3).strip()
    return [(a.get("family-names", ""), a.get("given-names", ""), a.get("orcid")) for a in authors]


def count_word(n: int) -> str:
    """``Four`` for 4 (the record text spells small counts out)."""
    return COUNT_WORDS[n] if 0 <= n < len(COUNT_WORDS) else str(n)


def record_metadata(authors: list, version: str, captures: int = len(PUBLISHED_STEMS)) -> dict:
    creators = []
    for family, given, orcid in authors:
        entry = {"name": "%s, %s" % (family, given)}
        if orcid:
            entry["orcid"] = orcid.rsplit("/", 1)[-1]
        creators.append(entry)
    return {
        "upload_type": "dataset",
        "title": "MemDiver x86_64 Linux memory captures with planted-secret ground truth "
                 "(Volatility 3 plugin validation corpus)",
        "creators": creators,
        "description": (
            "<p>%s full-memory LiME captures of an Ubuntu 24.04 x86_64 guest (kernel 6.8.0-136-generic, "
            "4- and 5-level paging) in which known TEST secrets were planted before the dump: dm-crypt (LUKS1, "
            "LUKS2, VeraCrypt, AES-192-XTS LUKS2 and plain, Serpent and Twofish LUKS2, Serpent-CBC plain and a VeraCrypt "
            "AES-Twofish-Serpent cascade), fscrypt v1/v2, eCryptfs, gocryptfs, kernel WireGuard and SSH sessions, plus "
            "sibling process groups, process-lineage edge cases and patched-code processes (an inline hook and a ptrace "
            "breakpoint next to an untouched control) with their procfs ground truth. Each capture ships its "
            "Volatility 3 symbol table (ISF), a machine-readable ground-truth sidecar and the guest-side "
            "artefacts it was taken from. The corpus is the real-data gate (<code>make validate</code>) of the "
            "MemDiver Volatility 3 plugins.</p><p>All secrets are planted test values generated for this "
            "corpus; no production key or personal data is contained.</p>") % count_word(captures),
        "access_right": "open",
        "license": "cc-by-4.0",
        "keywords": ["memory forensics", "Volatility 3", "Linux", "LiME", "ground truth", "dm-crypt",
                     "LUKS", "fscrypt", "eCryptfs", "gocryptfs", "WireGuard", "SSH", "key recovery",
                     "5-level paging", "process lineage", "code patching", "Serpent", "Twofish", "VeraCrypt"],
        "related_identifiers": [
            {"relation": "isSupplementTo", "identifier": REPO_URL, "resource_type": "software",
             "scheme": "url"},
        ],
        "version": version,
        "notes": "Software DOI: " + DOI_TODO + ".",
    }


def human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return str(n)


def readme(stems: list, sizes: dict, redactions: dict, authors: list) -> str:
    lines = [
        "# MemDiver x86_64 Linux memory captures with planted-secret ground truth",
        "",
        "%s full-memory captures (LiME) of an Ubuntu 24.04 x86_64 QEMU guest, kernel `6.8.0-136-generic`, "
        "made with the capture rig in [`tools/vol3_capture/`](%s/tree/main/tools/vol3_capture). "
        "Before each dump the rig planted known secrets and recorded them in a ground-truth sidecar."
        % (count_word(len(stems)), REPO_URL),
        "",
        "**Every secret in this record is a planted test value generated for this corpus.** "
        "No production key, credential or personal data is contained.",
        "",
        "Authors: " + "; ".join("%s %s" % (g, f) for f, g, _o in authors) + ".",
        "",
        "## Captures",
        "",
    ]
    for stem in stems:
        lines += ["### `%s`" % stem, "", STEM_NOTES.get(stem, ""), ""]
        for name in sorted(n for n in sizes if n.startswith(stem + ".")):
            lines.append("- `%s` (%s)" % (name, human(sizes[name])))
        lines.append("")
    lines += [
        "## Files per capture",
        "",
        "| Suffix | Content |",
        "|---|---|",
        "| `.lime.xz` | full physical memory, LiME format (4 GiB guest) |",
        "| `.isf.json.xz` | Volatility 3 symbol table for the guest kernel (dwarf2json) |",
        "| `.secrets.json` | ground truth, schema `memdiver-secrets-gt/1` ([description](%s)) |" % GT_SCHEMA_URL,
        "| `.secrets.tar.gz` | guest-side artefacts the ground truth was taken from (`/proc/keys`, "
        "`dmsetup table --showkeys`, `wg show`, pahole layouts, ...) |",
        "| `.ps_at_dump.txt` | `ps` inside the guest right before the dump |",
        "| `.vol3_pslist.txt` | stock Volatility 3 `linux.pslist` on the image |",
        "| `.meta.json` | acquisition metadata (sizes, sha256, timestamps) |",
        "| `.containers.tar.xz` | v2b and v2c only: the encrypted containers (LUKS1/LUKS2/VeraCrypt/fscrypt images, "
        "eCryptfs lower dir, gocryptfs cipher dir) and the sha256 of every planted file. The mount proof "
        "(`C-MOUNT1`) uses the v2b containers; the v2c ones are included for completeness |",
        "",
        "`SHA256SUMS` covers every published file; `SHA256SUMS.decompressed` gives the sha256 of each "
        "file after decompression.",
        "",
        "## Use with MemDiver",
        "",
        "```sh",
        "git clone %s && cd MemDiver" % REPO_URL,
        "make validate CORPUS_FETCH=1 CORPUS_RECORD=<this record's id or URL> CORPUS_DIR=/path/to/corpus",
        "```",
        "",
        "`scripts/fetch_contest_corpus.py` downloads the record, verifies `SHA256SUMS`, decompresses the "
        "`.xz` files, lays the captures out as the gate expects and prints the "
        "`export MEMDIVER_SECRETS_CORPUS=...` line. A local copy works too: "
        "`make validate CORPUS_FETCH=1 CORPUS_MIRROR=/path/to/downloaded/record`.",
        "",
        "## Redaction",
        "",
        "One cloud-init SSH authorised-key COMMENT inside the guest carried the name of an unrelated "
        "internal project. In the published images that word was overwritten with a filler of the same "
        "length, so no offset moves; nothing a plugin or the gate reads is affected. Each capture's "
        "`.meta.json` lists the overwritten byte ranges (`redactions`), the sha256 of the image as "
        "acquired (`dump_sha256_as_acquired`) and of the published image (`dump_sha256`).",
        "",
    ]
    for stem in stems:
        lines.append("- `%s`: %d range(s)" % (stem, len(redactions.get(stem, []))))
    lines += [
        "",
        "## Licence",
        "",
        "Data: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). "
        "The MemDiver software is Apache-2.0 (%s)." % REPO_URL,
        "",
        "Software DOI: " + DOI_TODO + ".",
        "",
    ]
    return "\n".join(lines)


def write_sums(out: Path, names, path_name: str, digests: dict = None) -> dict:
    digests = digests if digests is not None else {n: sha256_file(out / n) for n in sorted(names)}
    (out / path_name).write_text("".join("%s  %s\n" % (digests[n], n) for n in sorted(digests)))
    return digests


def read_sums_lines(path: Path) -> list:
    """``[(sha256, name)]`` of a ``sha256sum`` file, in file order."""
    lines = []
    for line in path.read_text().splitlines():
        if line.strip():
            digest, name = line.split("  ", 1)
            lines.append((digest, name))
    return lines


def ordered_stems(stems) -> list:
    """``stems`` without duplicates: the published ones in ``PUBLISHED_STEMS`` order, then the rest."""
    known = [s for s in PUBLISHED_STEMS if s in stems]
    return known + [s for s in dict.fromkeys(stems) if s not in PUBLISHED_STEMS]


def existing_record(out: Path) -> dict:
    """What an earlier build left in ``out``: checksum lines, its stems, files and redactions.

    The stems are the ``<stem>.meta.json`` files ``SHA256SUMS`` lists; their redactions come from
    those (published) meta files.
    """
    if not (out / SUMS).is_file() or not (out / SUMS_DECOMPRESSED).is_file():
        raise FileNotFoundError("--append needs a finished record with %s and %s in %s"
                                % (SUMS, SUMS_DECOMPRESSED, out))
    sums = read_sums_lines(out / SUMS)
    names = [n for _d, n in sums if n not in RECORD_TEXT]
    stems = [n[:-len(".meta.json")] for n in names if n.endswith(".meta.json")]
    redactions = {stem: json.loads((out / (stem + ".meta.json")).read_text()).get("redactions", [])
                  for stem in stems}
    return {"sums": sums, "decompressed": read_sums_lines(out / SUMS_DECOMPRESSED), "stems": stems,
            "names": names, "redactions": redactions}


def append_sums(out: Path, path_name: str, previous: list, digests: dict) -> None:
    """Rewrite ``path_name``: every earlier line byte-identical (a name in ``digests`` takes the
    new sha256 in place), then the new names, sorted."""
    known = {name for _d, name in previous}
    lines = ["%s  %s\n" % (digests.get(name, digest), name) for digest, name in previous]
    lines += ["%s  %s\n" % (digests[name], name) for name in sorted(digests) if name not in known]
    (out / path_name).write_text("".join(lines))


def build(corpus: Path, out: Path, stems, preset: str, words, host_paths, version: str, cff: Path,
          log=print, append: bool = False) -> dict:
    """Package ``stems`` into ``out``; with ``append`` add them to the record already there.

    Appending never reads or rewrites an earlier capture's files: README.md and
    zenodo_record.json are regenerated over all captures, and the earlier lines of both checksum
    files stay byte-identical (only README.md / zenodo_record.json get their new sha256).
    """
    pattern = leak_pattern(words, host_paths)
    tokens = [t for w in words for t in variants(w)]
    previous = existing_record(out) if append else None
    if previous:
        again = sorted(set(stems) & set(previous["stems"]))
        if again:
            raise ValueError("--append: %s already in the record; nothing written" % ", ".join(again))
    out.mkdir(parents=True, exist_ok=True)
    published, stats, redactions = {}, {}, {}
    for stem in stems:
        res = package_stem(corpus, out, stem, preset, tokens, pattern, log)
        published.update(res["published"])
        stats.update(res["stats"])
        redactions[stem] = res["redactions"]
    every_stem = ordered_stems(list(previous["stems"] if previous else []) + list(stems))
    if previous:
        redactions = dict(previous["redactions"], **redactions)
    names = list(published) + (previous["names"] if previous else [])
    sizes = {n: (out / n).stat().st_size for n in names}
    authors = citation_authors(cff)
    text = readme(every_stem, sizes, redactions, authors)
    meta = json.dumps(record_metadata(authors, version, len(every_stem)), indent=2) + "\n"
    for name, data in (("README.md", text.encode()), ("zenodo_record.json", meta.encode())):
        check_clean(name, data, pattern)
        (out / name).write_bytes(data)
    digests = {n: sha256_file(out / n) for n in sorted(list(published) + list(RECORD_TEXT))}
    decompressed = {laid_out: (stats[name]["sha256_decompressed"] if name.endswith(".xz") else digests[name])
                    for name, laid_out in published.items()}
    if previous:
        append_sums(out, SUMS, previous["sums"], digests)
        append_sums(out, SUMS_DECOMPRESSED, previous["decompressed"], decompressed)
    else:
        write_sums(out, digests, SUMS, digests)
        write_sums(out, decompressed, SUMS_DECOMPRESSED, decompressed)
    return {"stats": stats, "redactions": redactions, "digests": digests, "sizes": sizes}


def main(argv=None) -> int:
    repo = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", default=os.environ.get("MEMDIVER_SECRETS_CORPUS", ""),
                    help="directory with the captures (default: $MEMDIVER_SECRETS_CORPUS)")
    ap.add_argument("--out", help="output directory, e.g. ../vol3contest/zenodo")
    ap.add_argument("--check-only", metavar="DIR",
                    help="leak-check a finished record READ-ONLY (decompresses .xz/.gz; writes nothing)")
    ap.add_argument("--stem", action="append", dest="stems", help="capture stem (repeatable; default: every published one)")
    ap.add_argument("--xz-preset", default="6", help="xz preset (default 6; 1 is ~6x faster, ~8%% larger)")
    ap.add_argument("--redact", action="append", default=[], metavar="WORD",
                    help="withheld word: same-length overwrite in images, abort elsewhere (repeatable)")
    ap.add_argument("--host-path", action="append", default=None, metavar="PATH",
                    help="host path that must not appear in any published file (default: $HOME)")
    ap.add_argument("--version", default="1.0", help="record version (default 1.0)")
    ap.add_argument("--append", action="store_true",
                    help="add --stem capture(s) to the finished record in --out: earlier captures' files and "
                         "checksum lines are kept byte-identical; README.md and zenodo_record.json are "
                         "regenerated over all captures")
    args = ap.parse_args(argv)
    host_paths = args.host_path if args.host_path is not None else [str(Path.home())]
    if args.check_only:
        if not Path(args.check_only).is_dir():
            ap.error("--check-only must be a directory")
        dirty = check_only(Path(args.check_only), leak_pattern(args.redact, host_paths))
        for name, hits in sorted(dirty.items()):
            print("LEAK %s: %s" % (name, hits[:5]), file=sys.stderr)
        print("CHECK_ONLY %s: %d dirty file(s)" % ("FAILED" if dirty else "CLEAN", len(dirty)))
        return 2 if dirty else 0
    if not args.out:
        ap.error("--out is required (unless --check-only)")
    if not args.corpus or not Path(args.corpus).is_dir():
        ap.error("--corpus (or MEMDIVER_SECRETS_CORPUS) must be a directory")
    if shutil.which("xz") is None:
        ap.error("xz not found on PATH")
    if args.append and not args.stems:
        ap.error("--append needs the --stem(s) to add")
    try:
        res = build(Path(args.corpus), Path(args.out), args.stems or PUBLISHED_STEMS, args.xz_preset,
                    args.redact, host_paths, args.version, repo / "CITATION.cff", append=args.append)
    except (LeakError, FileNotFoundError, ValueError) as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 2
    for name in sorted(res["digests"]):
        print("%-72s %12d  %s" % (name, (Path(args.out) / name).stat().st_size, res["digests"][name]))
    for name, s in sorted(res["stats"].items()):
        print("timing %s: %.1f s for %d input bytes" % (name, s["seconds"], s["input_bytes"]))
    for stem, ranges in res["redactions"].items():
        print("redactions %s: %s" % (stem, [r["offset"] for r in ranges]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
