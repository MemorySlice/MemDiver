"""Subcommands of ``package_zenodo.py`` for the datasets beyond the six LiME reference captures.

Every report is value-free: labels, categories, counts, offsets and sizes; never a needle value or
key byte. Needles come from private files passed by path (``--needles``, repeatable).

* ``lime-dry-run``  a LiME capture (reference or demo, e.g. v2f / v2g): the full redaction and leak
  check of ``build`` without writing or compressing; optionally compares every would-be published
  file with an existing record's ``SHA256SUMS.decompressed``.
* ``demo-tarball``  the deterministic ``ssh_wireshark_demo.tar.gz`` from its source directory.
* ``tree``          a directory dataset (``--profile wggo-lifecycle`` / ``ssh-msl``): selection,
  leak scan, size estimate (``--dry-run``) or the per-unit ``.tar.xz`` + checksums.
* ``redact-image``  same-length redaction of raw images / minidumps with context rules, protected
  ranges from VAs (skip-and-report on conflict) and a clone + in-place patched output.
* ``verify``        re-run the needle scan read-only on (redacted) files; exit 2 on any hit.
* ``size-report``   raw size and xz -6 / gzip -6 estimates per dataset.
* ``files`` / ``record``  the two data records (Linux, Windows): see ``zenodo_records.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import zenodo_needles as zn
import zenodo_patch as zp
import zenodo_records as zr
import zenodo_tree as zt

COMMANDS = ("lime-dry-run", "demo-tarball", "tree", "redact-image", "verify", "size-report", "files", "record")
PID_IN_NAME = re.compile(r"pid(\d+)")


class _NullSink:
    def write(self, data) -> int:
        return len(data)


def _needles(paths, host_paths) -> zn.NeedleSet:
    return zn.host_path_needles(zn.load_needles(paths or []), host_paths or [])


def _words(args) -> list:
    """``--redact`` words plus every line of the ``--needles`` text files (never printed)."""
    words = list(args.redact)
    for path in args.needles or []:
        if Path(path).suffix == ".json":
            raise ValueError("lime-dry-run takes a text file of withheld words, not a JSON needle spec")
        words += [ln.strip() for ln in Path(path).read_text().splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]
    return words


def _human_sizes(est: dict) -> str:
    return "raw %d B, xz-6 ~%d B, gzip-6 ~%d B%s" % (
        est["raw_bytes"], est["xz6_bytes"], est["gzip6_bytes"], "" if est["exact"] else " (sampled)")


# --------------------------------------------------------------------------- lime-dry-run


def lime_dry_run(core, corpus: Path, stem: str, words, host_paths, sample_mib: int = 64) -> dict:
    """Everything ``build`` would publish for ``stem``, as ``{laid-out name: sha256}`` plus stats,
    without writing: the image is redacted into a null sink, the other files leak-checked."""
    files = core.plan(corpus, stem)
    pattern = core.leak_pattern(words, host_paths)
    tokens = [t for w in words for t in core.variants(w)]
    small = {ext: files[ext].read_bytes() for ext in core.VERBATIM + (".meta.json",) if ext in files}
    for ext, data in small.items():
        if ext != ".meta.json":
            core.check_verbatim(stem + ext, data, pattern)
    protected = core.protected_ranges(json.loads(small[".secrets.json"]), files[".lime"]) if tokens else []
    digests, image, sizes = {}, None, {}
    for ext in core.COMPRESSED:
        if ext not in files:
            continue
        with open(files[ext], "rb") as f:
            info = core.redact_stream(f, _NullSink(), tokens if ext == ".lime" else (), pattern,
                                      protected=protected if ext == ".lime" else ())
        if ext != ".lime" and info["redactions"]:
            raise core.LeakError("%s%s holds a withheld word" % (stem, ext))
        digests[stem + ext] = info["sha256_after"]
        image = info if ext == ".lime" else image
        sizes[stem + ext] = zt.estimate_sizes([files[ext]], sample_mib)
    for ext, data in small.items():
        if ext == ".meta.json":
            data = core.published_meta(data, stem, image, pattern)
        digests[stem + ext] = hashlib.sha256(data).hexdigest()
        sizes[stem + ext] = {"raw_bytes": len(data)}
    return {"digests": digests, "sizes": sizes, "protected_pages": len(protected),
            "redactions": image["redactions"] if image else []}


def compare_with_record(core, digests: dict, record: Path) -> dict:
    """``{name: "identical" | "differs" | "absent"}`` against ``record/SHA256SUMS.decompressed``."""
    published = {name: digest for digest, name in core.read_sums_lines(Path(record) / core.SUMS_DECOMPRESSED)}
    return {n: ("absent" if n not in published else "identical" if published[n] == d else "differs")
            for n, d in sorted(digests.items())}


def cmd_lime_dry_run(core, args) -> int:
    host_paths = args.host_path if args.host_path is not None else [str(Path.home())]
    status = 0
    for stem in args.stems:
        res = lime_dry_run(core, Path(args.corpus), stem, _words(args), host_paths, args.sample_mib)
        print("%s: leak check CLEAN, %d redaction range(s), %d protected page(s)"
              % (stem, len(res["redactions"]), res["protected_pages"]))
        for name, est in sorted(res["sizes"].items()):
            print("  %-80s %s" % (name, _human_sizes(est) if "xz6_bytes" in est else "%d B" % est["raw_bytes"]))
        if args.compare_record:
            cmp = compare_with_record(core, res["digests"], Path(args.compare_record))
            for name, verdict in cmp.items():
                print("  compare %-72s %s" % (name, verdict))
            status = status or (0 if all(v == "identical" for v in cmp.values()) else 3)
    return status


# --------------------------------------------------------------------------- tree


def scan_files(paths, ns: zn.NeedleSet, engine: str = "auto") -> dict:
    """``{path: {"leaks": {category|label|enc: n}, "rejected": n}}`` for files with any hit."""
    anchors = zn.build_anchors(ns.needles)
    located = zn.locate([str(p) for p in paths], anchors, engine)
    out = {}
    for path, offsets in sorted(located.items()):
        patches, rejected = zn.find_patches(path, ns, engine, anchors, offsets)
        if patches or rejected:
            out[path] = {"leaks": zn.summarise(patches, ns.needles), "rejected": sum(rejected.values())}
    return out


def tree_build(root: Path, out: Path, name: str, profile: dict, preset: str) -> dict:
    """Write ``<name>.<unit>.tar.xz`` per unit and ``<name>.<top file>``; returns checksum maps."""
    out.mkdir(parents=True, exist_ok=True)
    sel = zt.select_tree(root, profile)
    published, decompressed = {}, {}
    for unit, files in sel["units"].items():
        extra = {"SHA256SUMS": zt.unit_sums(root / unit, files)} if profile["unit_sums"] else None
        dst = out / ("%s.%s.tar.xz" % (name, unit))
        info = zt.xz_tar_unit(root / unit, files, dst, preset, extra)
        published[dst.name] = info["sha256"]
        decompressed[dst.name[:-3]] = info["sha256_decompressed"]
    for top in sel["top"]:
        dst = out / ("%s.%s" % (name, top))
        published[dst.name] = decompressed[dst.name] = zt.copy_file(root / top, dst)
    for fname, digests in (("SHA256SUMS", published), ("SHA256SUMS.decompressed", decompressed)):
        (out / fname).write_text("".join("%s  %s\n" % (d, n) for n, d in sorted(digests.items())))
    return {"published": published, "decompressed": decompressed}


def cmd_tree(_core, args) -> int:
    root, profile = Path(args.source), zt.PROFILES[args.profile]
    sel = zt.select_tree(root, profile)
    paths = zt.selected_paths(root, sel)
    print("%s: %d unit(s), %d file(s) kept, %d top-level; dropped %s"
          % (args.name, len(sel["units"]), len(paths), len(sel["top"]), dict(sorted(sel["dropped"].items()))))
    host_paths = args.host_path if args.host_path is not None else [str(Path.home())]
    hits = scan_files(paths, _needles(args.needles, host_paths), args.engine)
    leaks = {p: h for p, h in hits.items() if h["leaks"]}
    print("leak scan: %d file(s) with hits, %d with out-of-context matches only"
          % (len(leaks), len(hits) - len(leaks)))
    for path, h in sorted(leaks.items()):
        print("  LEAK %s: %s" % (Path(path).relative_to(root), h["leaks"]), file=sys.stderr)
    print("size: " + _human_sizes(zt.estimate_sizes(paths, args.sample_mib)))
    if leaks:
        return 2
    if args.dry_run:
        return 0
    if not args.out:
        raise SystemExit("tree: --out is required without --dry-run")
    res = tree_build(root, Path(args.out), args.name, profile, args.xz_preset)
    for name, digest in sorted(res["published"].items()):
        print("%s  %s" % (digest, name))
    return 0


# --------------------------------------------------------------------------- redact-image / verify


def _is_minidump(path) -> bool:
    with open(path, "rb") as f:
        return f.read(4) == zp.MDMP_MAGIC


def image_protected(path, vas: dict, memmaps: dict, before: int, after: int):
    """Protected ``[(start, end, label, va)]`` of one file: a minidump uses its own memory list and
    the pid in its file name; a raw image every ``--memmap PID=CSV``."""
    out, unmapped = [], 0
    if not vas:
        return out, unmapped
    if _is_minidump(path):
        m = PID_IN_NAME.search(Path(path).name)
        pids = [int(m.group(1))] if m else []
        translators = {pid: zp.minidump_translator(path) for pid in pids}
    else:
        translators = {pid: zp.memmap_translator(csv) for pid, csv in memmaps.items()}
    for pid, translate in sorted(translators.items()):
        ranges, missing = zp.protected_byte_ranges(vas.get(pid, []), translate, "pid%d" % pid, before, after)
        out += ranges
        unmapped += missing
    return sorted(out), unmapped


def plan_image(path, ns: zn.NeedleSet, protected, engine: str = "auto") -> dict:
    """Patches (identity first, later categories overwrite), conflicts and rejection counts."""
    patches, rejected = zn.find_patches(path, ns, engine)
    patches = patches + zn.range_patches(ns, path)

    def priority(nid):
        return 0 if nid >= 0 and ns.needles[nid].category == "identity" else 1
    keep, conflicts = zp.plan_patches(patches, protected, priority)
    for c in conflicts:
        n = ns.needles[c["nid"]] if c["nid"] >= 0 else None
        c["label"] = "%s|%s|%s" % ((n.category, n.label, n.enc) if n else ("range", "range", "bin"))
    return {"keep": keep, "conflicts": conflicts, "rejected": rejected,
            "counts": zn.summarise(keep, ns.needles)}


def verify_image(path, ns: zn.NeedleSet, protected=(), engine: str = "auto"):
    """``(leak counts outside protected ranges, number of hits kept inside them by design)``."""
    residue, _rejected = zn.find_patches(path, ns, engine)
    outside, inside = zp.plan_patches(residue, protected)
    return zn.summarise(outside, ns.needles), len(inside)


def _parse_memmaps(items) -> dict:
    out = {}
    for item in items or []:
        pid, _, csv = item.partition("=")
        out[int(pid)] = csv
    return out


def cmd_redact_image(_core, args) -> int:
    ns = _needles(args.needles, args.host_path)
    vas = zp.load_vas(args.vas) if args.vas else {}
    memmaps = _parse_memmaps(args.memmap)
    report, status = {}, 0
    for path in args.files:
        protected, unmapped = image_protected(path, vas, memmaps, args.before, args.after)
        plan = plan_image(path, ns, protected, args.engine)
        entry = {"patches": len(plan["keep"]), "counts": plan["counts"],
                 "rejected_out_of_context": sum(plan["rejected"].values()),
                 "protected_ranges": len(protected), "protected_unmapped_bytes": unmapped,
                 "conflicts_skipped": [{k: c[k] for k in ("offset", "length", "label", "protected_label",
                                                           "protected_va")} for c in plan["conflicts"]]}
        if not args.dry_run:
            dst = Path(args.out_dir) / Path(path).name
            entry["apply"] = zp.clone_and_patch(path, dst, plan["keep"], protected)
            leaks, kept = verify_image(dst, ns, protected, args.engine)
            entry["verify_leaks"], entry["verify_protected_kept"] = sum(leaks.values()), kept
            status = status or (0 if entry["apply"]["protected_identical"] and not entry["verify_leaks"] else 2)
        report[Path(path).name] = entry
        print("%s: %d patch(es), %d conflict(s) skipped, %d out-of-context, %d protected range(s)%s"
              % (Path(path).name, entry["patches"], len(entry["conflicts_skipped"]),
                 entry["rejected_out_of_context"], len(protected),
                 "" if args.dry_run else ", protected identical %s, residue %d"
                 % (entry["apply"]["protected_identical"], entry["verify_leaks"])))
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=1) + "\n")
    return status


def _expand(paths) -> list:
    out = []
    for p in map(Path, paths):
        out += sorted(q for q in p.rglob("*") if q.is_file()) if p.is_dir() else [p]
    return out


def cmd_verify(_core, args) -> int:
    ns = _needles(args.needles, args.host_path)
    files = _expand(args.paths)
    hits = scan_files(files, ns, args.engine)
    total = 0
    for path in files:
        h = hits.get(str(path), {"leaks": {}, "rejected": 0})
        n = sum(h["leaks"].values())
        total += n
        print("%-60s leaks %d, out-of-context %d%s" % (path.name, n, h["rejected"],
                                                        (" " + json.dumps(h["leaks"])) if n else ""))
    print("VERIFY %s: %d file(s), %d needle(s), %d leak hit(s)"
          % ("CLEAN" if not total else "FAILED", len(files), len(ns.needles), total))
    return 2 if total else 0


# --------------------------------------------------------------------------- small commands


def cmd_demo_tarball(_core, args) -> int:
    digest = zt.deterministic_tar_gz(Path(args.src), Path(args.out), args.prefix)
    print("%s  %s" % (digest, Path(args.out).name))
    return 0


def cmd_size_report(_core, args) -> int:
    for path in args.paths:
        files = _expand([path])
        print("%-60s %d file(s), %s" % (Path(path).name, len(files),
                                        _human_sizes(zt.estimate_sizes(files, args.sample_mib))))
    return 0


# --------------------------------------------------------------------------- parser


def _common(p, needles_required: bool = False) -> None:
    p.add_argument("--needles", action="append", required=needles_required, metavar="FILE",
                   help="private needle file (.json spec or one needle per line; repeatable)")
    p.add_argument("--host-path", action="append", default=None, metavar="PATH",
                   help="host path that must not appear (repeatable)")
    p.add_argument("--engine", choices=("auto", "rg", "python"), default="auto")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="package_zenodo.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("lime-dry-run", help="redaction + leak check of LiME captures, nothing written")
    p.add_argument("--corpus", required=True)
    p.add_argument("--stem", action="append", dest="stems", required=True)
    p.add_argument("--redact", action="append", default=[], metavar="WORD")
    p.add_argument("--needles", action="append", metavar="FILE", help="text file of withheld words")
    p.add_argument("--host-path", action="append", default=None, metavar="PATH")
    p.add_argument("--compare-record", metavar="DIR", help="record whose SHA256SUMS.decompressed to compare")
    p.add_argument("--sample-mib", type=int, default=64)
    p = sub.add_parser("demo-tarball", help="deterministic ssh_wireshark_demo.tar.gz")
    p.add_argument("--src", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--prefix", default="ssh_wireshark_demo")
    p = sub.add_parser("tree", help="directory dataset: select, leak-scan, estimate, package")
    p.add_argument("--source", required=True)
    p.add_argument("--profile", choices=sorted(zt.PROFILES), required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--out")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--xz-preset", default="6")
    p.add_argument("--sample-mib", type=int, default=64)
    _common(p)
    p = sub.add_parser("redact-image", help="same-length redaction of raw images / minidumps")
    p.add_argument("files", nargs="+")
    p.add_argument("--out-dir")
    p.add_argument("--vas", help="JSON {pid: [va]} of bytes a proof reads")
    p.add_argument("--memmap", action="append", metavar="PID=CSV", help="windows.memmap CSV of a raw image")
    p.add_argument("--before", type=int, default=zp.PROTECT_BEFORE)
    p.add_argument("--after", type=int, default=zp.PROTECT_AFTER)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--report", help="write the value-free JSON report here")
    _common(p, needles_required=True)
    p = sub.add_parser("verify", help="read-only needle scan of (redacted) files; exit 2 on a hit")
    p.add_argument("paths", nargs="+")
    _common(p, needles_required=True)
    p = sub.add_parser("size-report", help="raw / xz -6 / gzip -6 estimate per dataset")
    p.add_argument("paths", nargs="+")
    p.add_argument("--sample-mib", type=int, default=64)
    zr.add_parsers(sub)
    return ap


HANDLERS = {"lime-dry-run": cmd_lime_dry_run, "demo-tarball": cmd_demo_tarball, "tree": cmd_tree,
            "redact-image": cmd_redact_image, "verify": cmd_verify, "size-report": cmd_size_report,
            **zr.HANDLERS}


def main(core, argv) -> int:
    args = parser().parse_args(argv)
    if args.command == "redact-image" and not args.dry_run and not args.out_dir:
        raise SystemExit("redact-image: --out-dir is required without --dry-run")
    try:
        return HANDLERS[args.command](core, args)
    except (core.LeakError, FileNotFoundError, FileExistsError, ValueError, RuntimeError) as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 2
