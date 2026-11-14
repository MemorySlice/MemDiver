#!/usr/bin/env python3
"""Time-to-plugin table: run ``synthesize_vol3_plugin`` end to end per target and tabulate it.

For every target it records the inputs (source kind and count, key source, locator, oracles),
the synthesis wall time (the whole call: learn, emit, self-test AND the proof run), the proven
count, the proof class (artefact / derived-state / packet-residue), the regime and the vol
versions the proof ran under. Output: JSON (``--out-json``) and a markdown table
(``--out-md``). Targets run one after the other, never in parallel (shared machine).

Inputs are environment variables only (never paths in the repo):

* ``MEMDIVER_SECRETS_CORPUS``  dir of the acquired-secrets captures (``<stem>.lime`` ...);
* ``MEMDIVER_VOL3_VOL``        the stock ``vol`` (default: ``vol`` beside this python / on PATH);
* ``MEMDIVER_VOL3_ALT_VOL_PY`` a second tree's ``vol.py`` (e.g. 2.28.2), run under this python.

A private ``VOLATILITY3_CACHE_PATH`` (one per vol tree, under ``--work``) is always set.
Targets whose inputs are missing are recorded as ``skipped`` with the reason, never invented.

    python scripts/time_to_plugin.py --work /tmp/ttp --out-json ttp.json --out-md ttp.md
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

REPO = Path(__file__).resolve().parents[1]
SAMPLES = REPO / "samples"
STEM_B = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
SSH_KINDS = ("enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c")
SSH_LEARN = {"dropbear": [11642, 11653, 11664], "openssh": [11794, 11892, 11848]}
SSH_HELD = {"dropbear": 11675, "openssh": 11948}
GO_DAEMONS = (11970, 12011, 12056)
GO_HELD = 11970
#: Refused by design (one capture cannot tell a constant from a secret); only run on request.
SINGLE_SLICE_TARGETS = ("gocryptfs_aes", "gocryptfs_xchacha")

ARTEFACT_KINDS = ("gocryptfs-gcm", "luks", "xts-fsmagic")
HAND_WRITTEN = {
    "libssh": ("ssh_libssh_client.msl.gz", "memdiver.ssh.SSHKeys"),
    "wolfssh": ("ssh_wolfssh_client.msl.gz", "memdiver.ssh.SSHKeys"),
    "wireguard-go": ("wireguard_go_initiator.msl.gz / wireguard_go_psk.msl.gz",
                     "memdiver.wireguard_go.WireGuardGo"),
}
NOT_SYNTHESIZED = ("no synthesis test or call exists for these samples; they are proven by a "
                   "hand-written plugin (%s)")

EVIDENCE = (
    "Synthesis never reads source code or symbols of the target program. The gocryptfs binary on "
    "the captures is stripped (no .symtab; measured in R0, pagecache_go.md). Synthesis consumes "
    "only (1) memory bytes of the dumps, (2) the ground-truth key or a located candidate, and "
    "(3) an oracle sample. Code path: `app/vol3_synth.py::synthesize_vol3_plugin` -> "
    "`_synth_build_recipe` -> `architect/vol3_recipe.py::recipe_from_located_key` (locates the "
    "key bytes with `engine/key_location`, measures the static mask of the surrounding bytes "
    "with `StaticChecker`) or `recipe_from_pointer_paths` -> "
    "`engine/pointer_paths.py::learn_paths_from_sources` (pointer words in memory, keyed by "
    "VMA path and offset, not by symbol) -> `architect/vol3_plugin_v2.py.tmpl` render. The only "
    "symbol file involved is the kernel ISF that Volatility needs for page-table walking when "
    "a process view is proven inside the full image (`symbol_dirs`); it describes the kernel, "
    "not the program, and the locator never reads it.")


# --------------------------------------------------------------------------- pure helpers


def proof_class(oracle_ids: Sequence[str]) -> str:
    """``oracle:<kind>`` ids (as in the ``Proven`` column) -> the proof class, with counts if mixed."""
    counts: Dict[str, int] = {}
    for oracle_id in oracle_ids:
        kind = oracle_id.split(":", 1)[-1]
        cls = "artefact" if kind in ARTEFACT_KINDS else kind
        counts[cls] = counts.get(cls, 0) + 1
    if not counts:
        return "none"
    if len(counts) == 1 and next(iter(counts)) == "artefact":
        return "artefact"
    return ", ".join(f"{cls} x{n}" for cls, n in counts.items())


def seconds_text(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value:.1f} s"


def _version_cell(vol: Dict[str, Any]) -> str:
    if not vol:
        return "not run"
    proven = vol.get("proven")
    mark = "" if proven is None else (" proven" if proven else " NOT proven")
    return f"{vol.get('version') or '?'}{mark}"


def render_markdown(records: Sequence[Dict[str, Any]]) -> str:
    """The table, one row per record; a record with ``status`` != ``measured`` shows its note."""
    head = ("| Target | Sources (kind, n) | Key source | Locator | Oracles | Synthesis wall "
            "(stock / alt) | Proven | Proof class | Regime | vol stock | vol alt |")
    lines = [head, "|" + "---|" * 11]
    for rec in records:
        if rec.get("status") != "measured":
            note = rec.get("note") or rec.get("status", "")
            lines.append(f"| {rec['label']} | {note} |" + " |" * 9)
            continue
        inp = rec["inputs"]
        wall = rec["synth_seconds"]
        lines.append("| " + " | ".join([
            rec["label"],
            f"{inp['source_kind']}, {inp['n_sources']}",
            inp["key_source"],
            inp["locator"],
            ", ".join(inp["oracles"]),
            f"{seconds_text(wall.get('stock'))} / {seconds_text(wall.get('alt'))}",
            rec["proven"]["text"],
            rec["proof_class"],
            rec["regime"],
            _version_cell(rec["vol"].get("stock", {})),
            _version_cell(rec["vol"].get("alt", {})),
        ]) + " |")
    return "\n".join(lines) + "\n"


def render_section(records: Sequence[Dict[str, Any]]) -> str:
    """The text appended to docs/vol3/SYNTHESIS.md."""
    notes = [f"- **{r['label']}**: {r['note']}" for r in records if r.get("note")
             and r.get("status") == "measured"]
    return ("\n## Time to plugin\n\n"
            "Generated by `scripts/time_to_plugin.py` from real runs of `synthesize_vol3_plugin` "
            "(targets run one after the other on a shared machine, so the wall times are upper "
            "bounds). \"Synthesis wall\" is the whole call: locate, emit, self-test and the "
            "proof run (the msl rows prove in-process; the image rows prove inside the full "
            "4 GB image, which dominates the time). Stock / alt are the two Volatility trees "
            "the proof ran under.\n\n"
            + render_markdown(records)
            + ("\nNotes:\n\n" + "\n".join(notes) + "\n" if notes else "")
            + "\n**Evidence: no source, no symbols.** " + EVIDENCE + "\n")


# --------------------------------------------------------------------------- environment


class Env:
    """The two vol trees (launcher + private cache) and the corpus, all from the environment."""

    def __init__(self, work: Path) -> None:
        from memdiver.engine import vol3_subproc

        self.work = work
        work.mkdir(parents=True, exist_ok=True)
        stock = os.environ.get("MEMDIVER_VOL3_VOL") or shutil.which("vol") \
            or str(Path(sys.executable).with_name("vol"))
        alt = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY", "")
        self.trees: Dict[str, Dict[str, Any]] = {}
        for name, path in (("stock", stock), ("alt", alt)):
            if not path or not Path(path).is_file():
                continue
            launcher = vol3_subproc.resolve_launcher(
                vol_bin=path, vol_python=sys.executable if path.endswith(".py") else None)
            if launcher is None:
                continue
            version = vol3_subproc.probe_version(launcher)
            cache = work / f"volcache_{name}"
            cache.mkdir(exist_ok=True)
            self.trees[name] = {"bin": path, "launcher": launcher, "cache": cache,
                                "python": sys.executable if path.endswith(".py") else None,
                                "version": ".".join(map(str, version)) if version else None}
        corpus = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
        self.corpus: Optional[Path] = Path(corpus) if corpus else None

    def use_tree(self, name: str) -> None:
        os.environ["VOLATILITY3_CACHE_PATH"] = str(self.trees[name]["cache"])

    def corpus_missing(self) -> Optional[str]:
        needed = [f"{STEM_B}{ext}" for ext in (".lime", ".isf.json", ".secrets.json", ".meta.json")]
        if self.corpus is None:
            return "MEMDIVER_SECRETS_CORPUS is not set"
        absent = [n for n in needed if not (self.corpus / n).is_file()]
        return f"corpus lacks {absent}" if absent else None


def _timed(call: Callable[[], Any]) -> tuple:
    started = time.monotonic()
    result = call()
    return result, round(time.monotonic() - started, 1)


def _recipe_locator(result: Dict[str, Any]) -> str:
    return "+".join(dict.fromkeys(loc["kind"] for loc in result["recipe"]["locators"]))


def _oracle_ids(verdict: Dict[str, Any]) -> List[str]:
    """The distinct-per-key ``oracle:<kind>`` ids a verdict's proven hits carry."""
    labels = verdict.get("labels") or {}
    if labels:
        return [o for info in labels.values() for o in info.get("oracles", [])]
    return [h.get("proven") or f"oracle:{h.get('oracle', '?')}"
            for h in verdict.get("proven_hits", [])]


def _record(rec_id: str, label: str, **fields: Any) -> Dict[str, Any]:
    return {"id": rec_id, "label": label, "status": "measured", "note": "", **fields}


def _skipped(rec_id: str, label: str, note: str, status: str = "skipped") -> Dict[str, Any]:
    return {"id": rec_id, "label": label, "status": status, "note": note}


# --------------------------------------------------------------------------- in-repo samples


def _unpack(entry: Dict[str, Any], work: Path) -> Path:
    target = work / entry["msl"]
    if not target.is_file():
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
    return target


def _vol_rows_on_msl(env: Env, tree: str, plugin_dir: str, target: str, msl: Path,
                     oracle_sample: Path) -> List[dict]:
    import dataclasses

    from memdiver.app.vol3_synth import vol3_plugin_dir
    from memdiver.engine import vol3_subproc

    t = env.trees[tree]
    spec = dataclasses.replace(
        vol3_subproc.named_plugin_spec(
            target, msl, plugin_dirs=[Path(vol3_plugin_dir()["path"]), Path(plugin_dir)],
            plugin_args=["--oracle-sample", str(oracle_sample)]),
        cache_path=str(t["cache"]))
    return vol3_subproc.run_vol(t["launcher"], spec, timeout=1800).raise_for_status().rows


def run_gocryptfs_samples(env: Env, rec_id: str, label: str, ciphers: Sequence[str]) -> Dict[str, Any]:
    from memdiver.services import synthesize_vol3_plugin

    manifest = json.loads((SAMPLES / "samples.json").read_text())
    entries = [manifest["slices"][c] for c in ciphers]
    work = env.work / "samples"
    work.mkdir(exist_ok=True)
    msls = [_unpack(e, work) for e in entries]
    case = env.work / "case" / rec_id
    case.mkdir(parents=True, exist_ok=True)
    env.use_tree("stock")
    result, secs = _timed(lambda: synthesize_vol3_plugin(
        dump_paths=[str(p) for p in msls], name=f"memdiver_ttp_{rec_id}",
        key_hex=[e["master_key_hex"] for e in entries], oracle_kind="gocryptfs-gcm",
        oracle_sample_path=[str(SAMPLES / e["oracle_sample"]) for e in entries],
        case_dir=str(case)))
    target = f"{result['recipe']['name']}.{result['recipe']['class_name']}"
    expected = sum(len(e["key_vas"]) for e in entries)
    vol: Dict[str, Dict[str, Any]] = {}
    oracle_ids: List[str] = []
    for tree in env.trees:
        proven = 0
        for entry, msl in zip(entries, msls):
            rows = _vol_rows_on_msl(env, tree, result["plugin_dir"], target, msl,
                                    SAMPLES / entry["oracle_sample"])
            hit = [r for r in rows if r["Proven"].startswith("oracle:")
                   and r["KeyHex"] == entry["master_key_hex"]]
            proven += len(hit)
            if tree == "stock":
                oracle_ids += [r["Proven"] for r in hit]
        vol[tree] = {"version": env.trees[tree]["version"], "proven": proven == expected,
                     "proven_rows": proven}
    return _record(
        rec_id, label,
        inputs={"source_kind": "msl slice (gz sample)", "n_sources": len(msls),
                "key_source": "GT (master key from samples.json)", "locator": _recipe_locator(result),
                "oracles": ["gocryptfs-gcm"]},
        synth_seconds={"stock": secs, "alt": None},
        proven={"proved": vol["stock"]["proven_rows"], "total": expected,
                "text": f"{vol['stock']['proven_rows']}/{expected} key occurrences (vol rows)"},
        proof_class=proof_class(oracle_ids), regime="VA (single process, key VA fixed per slice)",
        vol=vol, synth_proven=result["proven"],
        note="synthesis proves in-process on the .msl; the vol columns re-run the emitted plugin "
             "under each tree with the sample's own oracle file. Wall time is synthesis only "
             "(alt column: synthesis does not use vol here). One slice alone is refused by "
             "design (high-entropy static run next to the key: a constant and a secret cannot "
             "be told apart from one capture), so aes and xchacha are synthesized together "
             "from the two slices, as the committed plugin was.")


# --------------------------------------------------------------------------- image targets


def _symdir(env: Env) -> Path:
    from memdiver.engine.vol3_subproc import isf_symbol_dir

    return isf_symbol_dir(env.corpus / f"{STEM_B}.isf.json", env.work / "sym" / STEM_B)


def _views(env: Env, pids: Sequence[int]) -> List[str]:
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind

    meta = json.loads((env.corpus / f"{STEM_B}.meta.json").read_text())
    prof = ProfileRef(str(env.corpus / f"{STEM_B}.isf.json"), sha256=meta.get("isf_sha256"),
                      origin="explicit")
    out = env.work / "mdview" / STEM_B
    out.mkdir(parents=True, exist_ok=True)
    return [str(ViewDescriptor(str(env.corpus / f"{STEM_B}.lime"), meta["dump_sha256"],
                               ViewKind.PROCESS, pid=p, profile=prof).write(out / f"{p}.mdview"))
            for p in pids]


def _sidecar(env: Env) -> Dict[int, Dict[str, Any]]:
    data = json.loads((env.corpus / f"{STEM_B}.secrets.json").read_text())
    return {r["pid"]: r for r in data["siblings"]}


def _ssh_key(env: Env, group: str, pid: int, kind: str) -> bytes:
    from memdiver.vol3plugins.linux.secrets import aes

    what, direction = kind.split("_")
    key = bytes.fromhex(_sidecar(env)[pid]["ssh"]["session_keys"][direction][f"{what}_key_hex"])
    # dropbear (libtomcrypt) keeps no natural enc key in memory, only rk[] = the word-swapped key
    return aes.swap_words(key) if group == "dropbear" and kind.startswith("enc") else key


def _image_pass(env: Env, tree: str, call: Callable[..., Any], rec_id: str) -> tuple:
    env.use_tree(tree)
    t = env.trees[tree]
    case = env.work / "case" / f"{rec_id}_{tree}"
    case.mkdir(parents=True, exist_ok=True)
    return _timed(lambda: call(vol_bin=t["bin"], vol_python=t["python"], case_dir=str(case)))


def _image_record(env: Env, rec_id: str, label: str, runs: Dict[str, Any], inputs: Dict[str, Any],
                  regime: str, note: str, labels_total: Optional[int] = None) -> Dict[str, Any]:
    """*runs*: tree -> (result, seconds, held verdict). Judged on the held-out pid."""
    vol, wall = {}, {}
    for tree, (result, secs, held) in runs.items():
        wall[tree] = secs
        vol[tree] = {"version": env.trees[tree]["version"], "proven": bool(held.get("proven")),
                     "held_out": held.get("held_out")}
    first_result, _secs, first_held = runs["stock"]
    if labels_total is not None:
        info = first_held.get("labels") or {}
        done = sum(1 for v in info.values() if v.get("proven"))
        text = f"{done}/{labels_total} labels (held-out pid)"
        proved, total = done, labels_total
    else:
        proved, total = len(first_held.get("proven_hits", [])), 1
        text = f"{'1' if first_held.get('proven') else '0'}/1 held-out daemon ({proved} hit)"
        proved = int(bool(first_held.get("proven")))
    return _record(rec_id, label, inputs={**inputs, "locator": _recipe_locator(first_result)},
                   synth_seconds={"stock": wall.get("stock"), "alt": wall.get("alt")},
                   proven={"proved": proved, "total": total, "text": text},
                   proof_class=proof_class(_oracle_ids(first_held)), regime=regime, vol=vol,
                   synth_proven=first_result["proven"], note=note)


def run_ssh_group(env: Env, group: str) -> Dict[str, Any]:
    from memdiver.services import synthesize_vol3_plugin

    rec_id, label = f"{group}_multikey", f"{group} multi-key (3 to 1, v2b)"
    why = env.corpus_missing()
    if why:
        return _skipped(rec_id, label, why)
    learn, held = SSH_LEARN[group], SSH_HELD[group]
    keys = [{"label": kind, "key_hex": [_ssh_key(env, group, p, kind).hex() for p in learn],
             "full_image_key_hex": _ssh_key(env, group, held, kind).hex()} for kind in SSH_KINDS]
    sym = [str(_symdir(env))]
    views = _views(env, learn)
    runs: Dict[str, Any] = {}
    for tree in env.trees:
        def call(**extra: Any) -> Any:
            return synthesize_vol3_plugin(
                dump_paths=views, name=f"memdiver_ttp_{group}", keys=keys, keys_kind="ssh",
                verify_on=(), prove_pids=[held], symbol_dirs=sym, **extra)
        result, secs = _image_pass(env, tree, call, rec_id)
        verdict = next(v for v in result["verdicts"] if v.get("pid") == held)
        runs[tree] = (result, secs, verdict)
    return _image_record(
        env, rec_id, label, runs,
        {"source_kind": "mdview process views (sibling processes, one image)", "n_sources": len(learn),
         "key_source": "GT (sidecar session keys of the 3 learned pids)", "oracles":
         ["derived-state (enc, mac)", "packet-residue (mac)"]},
        regime={"dropbear": "VA (forked group: MAC keys at the same VA)",
                "openssh": "propagated (re-exec: 2 heap-layout families, pointer paths)"}[group],
        note=f"learned from pids {learn}, proven on held-out pid {held} in the full image; the "
             "held-out key hex is passed only as that pid's own evidence for the verdict.",
        labels_total=len(SSH_KINDS))


def _memoised(run: Callable[..., Any]) -> Callable[..., Any]:
    """The image-wide listings take minutes; run them once (per-inode dumps still run)."""
    memo: Dict[str, Any] = {}

    def cached(plugin: str, args: Sequence[str], out: Any) -> Any:
        if plugin in ("linux.pagecache.Files", "linux.psaux", "linux.mountinfo"):
            if plugin not in memo:
                memo[plugin] = run(plugin, args, out)
            return memo[plugin]
        return run(plugin, args, out)

    cached.framework = None  # type: ignore[attr-defined]
    return cached


def run_gocryptfs_heldout(env: Env) -> Dict[str, Any]:
    from memdiver.app.image_vault_sample import make_vol_runner, vault_sample_from_image
    from memdiver.services import synthesize_vol3_plugin

    rec_id, label = "gocryptfs_heldout", "gocryptfs held-out (page-cache vault, v2b)"
    why = env.corpus_missing()
    if why:
        return _skipped(rec_id, label, why)
    image, isf = env.corpus / f"{STEM_B}.lime", env.corpus / f"{STEM_B}.isf.json"
    truth = {pid: r["gocryptfs"] for pid, r in _sidecar(env).items() if r.get("group") == "gocryptfs"}
    env.use_tree("stock")
    work = env.work / "gocryptfs_vault"
    run = _memoised(make_vol_runner(image, isf, work, env.trees["stock"]["cache"],
                                    vol_bin=env.trees["stock"]["bin"]))
    vaults: Dict[int, Path] = {}
    started = time.monotonic()
    for pid in GO_DAEMONS:
        sample, meta = vault_sample_from_image(image, isf, pid, "gocryptfs", out_dir=work / "vaults",
                                               cache_path=env.trees["stock"]["cache"], runner=run)
        if sample is None:
            return _skipped(rec_id, label, f"page-cache vault not recovered for {pid}: {meta}",
                            status="failed")
        vaults[pid] = sample
    vault_seconds = round(time.monotonic() - started, 1)
    learned = [p for p in GO_DAEMONS if p != GO_HELD]
    views = _views(env, learned)
    runs: Dict[str, Any] = {}
    for tree in env.trees:
        def call(**extra: Any) -> Any:
            return synthesize_vol3_plugin(
                dump_paths=views, name="memdiver_ttp_gocryptfs_heldout",
                key_hex=[truth[p]["master_key_hex"] for p in learned], oracle_kind="gocryptfs-gcm",
                oracle_sample_path=[str(vaults[p]) for p in learned], prove_pids=[GO_HELD],
                full_image_sample=str(vaults[GO_HELD]), symbol_dirs=[str(_symdir(env))], **extra)
        result, secs = _image_pass(env, tree, call, rec_id)
        verdict = next(v for v in result["verdicts"] if v.get("pid") == GO_HELD)
        runs[tree] = (result, secs, verdict)
    rec = _image_record(
        env, rec_id, label, runs,
        {"source_kind": "mdview process views (independent daemons, one image)",
         "n_sources": len(learned), "key_source": "GT (sidecar master keys of the 2 learned pids)",
         "oracles": ["gocryptfs-gcm (held-out vault from the image page cache)"]},
        regime="independent (own ASLR-off Go heap per daemon, key VA differs: anchor, not VA)",
        note=f"learned from pids {learned}, proven on held-out pid {GO_HELD} with ITS OWN vault "
             f"recovered from the same image's page cache (no ground truth of the held-out "
             f"daemon). Recovering the three vaults took {vault_seconds} s and is not in the "
             "synthesis wall time.")
    rec["vault_recovery_seconds"] = vault_seconds
    return rec


# --------------------------------------------------------------------------- orchestration


def hand_written_records() -> List[Dict[str, Any]]:
    return [_skipped("hand_" + key.replace("-", "_"), key, "hand-written plugin, n/a: "
                     + NOT_SYNTHESIZED % plugin, status="n/a")
            for key, (_file, plugin) in HAND_WRITTEN.items()]


def target_table(env: Env) -> Dict[str, Callable[[], Dict[str, Any]]]:
    return {
        "gocryptfs_aes": lambda: run_gocryptfs_samples(env, "gocryptfs_aes", "gocryptfs aes (sample)", ["aes"]),
        "gocryptfs_xchacha": lambda: run_gocryptfs_samples(
            env, "gocryptfs_xchacha", "gocryptfs xchacha (sample)", ["xchacha"]),
        "gocryptfs_both": lambda: run_gocryptfs_samples(
            env, "gocryptfs_both", "gocryptfs aes + xchacha (samples, committed recipe)", ["aes", "xchacha"]),
        "dropbear_multikey": lambda: run_ssh_group(env, "dropbear"),
        "openssh_multikey": lambda: run_ssh_group(env, "openssh"),
        "gocryptfs_heldout": lambda: run_gocryptfs_heldout(env),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--work", required=True, type=Path, help="scratch dir (caches, views, plugins)")
    parser.add_argument("--out-json", required=True, type=Path)
    parser.add_argument("--out-md", required=True, type=Path)
    parser.add_argument("--targets", default="all", help="comma list of target ids, or all")
    parser.add_argument("--force", action="store_true", help="re-run targets already in --out-json")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    env = Env(args.work)
    if "stock" not in env.trees:
        print("no stock vol found (MEMDIVER_VOL3_VOL)", file=sys.stderr)
        return 2
    table = target_table(env)
    wanted = ([t for t in table if t not in SINGLE_SLICE_TARGETS] if args.targets == "all"
              else args.targets.split(","))
    done = {} if not args.out_json.is_file() else {
        r["id"]: r for r in json.loads(args.out_json.read_text())["records"]}
    for rec_id in wanted:
        if rec_id in done and not args.force and done[rec_id].get("status") == "measured":
            continue
        print(f"== {rec_id}", flush=True)
        try:
            done[rec_id] = table[rec_id]()
        except Exception as exc:  # a failed target is a row, not a crash of the table
            done[rec_id] = _skipped(rec_id, rec_id, f"{type(exc).__name__}: {str(exc)[:300]}",
                                    status="failed")
        args.out_json.write_text(json.dumps(
            {"trees": {n: t["version"] for n, t in env.trees.items()},
             "records": list(done.values())}, indent=1, default=str))
    records = [done[r] for r in table if r in done] + hand_written_records()
    args.out_md.write_text(render_markdown(records))
    print(args.out_md.read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
