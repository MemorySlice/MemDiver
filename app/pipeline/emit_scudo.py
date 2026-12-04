"""Emit and test the Volatility 3 plugin of a Scudo run (``scudo_block`` locator).

The plugin is learned from the run's REFERENCE hits only
(:func:`memdiver.architect.vol3_recipe_scudo.recipe_from_scudo_hits`): block signature,
key offset and the memory-only proof chains. It proves keys at run time without any
capture (``derived-state``). The run's own oracle (a pcap or a BYO script) then tests the
plugin:

1. **Run.** The rendered plugin runs in-process on every source ``.msl`` (the same
   ``FileLayer -> MslVasLayer -> MslLayer`` stack stock ``vol`` builds), with every
   candidate shown.
2. **Check.** Each distinct candidate key is checked with that dump's oracle: a BYO
   oracle as configured, a pcap run with the dump's own capture (``test_pcaps``, else the
   capture beside the dump with the same stem, else the dump stays untested).
3. **Mask.** Blocks whose key the oracle proved, in at least two dumps, give the byte
   mask (bytes equal in every such block; keys, pointer words and key-derived bytes are
   wildcards). The mask only ranks: the plugin never drops a block for it.
4. **Final.** The plugin is rendered again with the masks and steps 1-2 repeat, so the
   test report (``<name>_test.json``) describes the plugin that is written.

Per dump and per key the report says ``both`` (memory proof and oracle agree),
``pcap_only`` (the oracle proved a key the plugin could not prove from memory: a false
negative of the plugin's proof), ``memory_only`` (a key the plugin proved and the oracle
cannot check, e.g. a later epoch key that carried no traffic) or ``unverified``. Every
dump except the reference is held-out data: the deciding parameters come from the
reference alone.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("memdiver.app.pipeline.emit_scudo")

EMIT_TEMPLATE = "scudo_block"
SCUDO_TEST_VERSION = "0.1.0"
_STAGE = "emit_plugin"
#: Diagnostic codes of the test.
PEER_MISSED = "scudo.plugin.peer_missed"
PEER_UNTESTED = "scudo.plugin.peer_untested"
PCAP_ONLY = "scudo.plugin.pcap_only"
TEST_ORACLE_FAILED = "scudo.plugin.test_oracle_failed"
#: Per-dump counts of the test the run summary carries (no key bytes, no labels).
TEST_DUMP_FIELDS = ("dump", "role", "tested", "oracle", "pairing", "candidates", "both",
                    "pcap_only", "memory_only", "unverified")
#: Artifact kinds of the emit stage (the pipeline registers them under ``emit_plugin/``).
ARTIFACT_KINDS = ("vol3_plugin", "vol3_plugin_recipe", "vol3_plugin_test")

Verify = Callable[[bytes], bool]
_PATH_RE = re.compile(r"(?:^|; )path ([^;]+)")


@dataclass(frozen=True)
class PluginRow:
    """One raw row of the plugin's output on one dump."""

    key: bytes
    key_offset: int
    block: int
    labels: Tuple[str, ...]
    proven: str
    score: Optional[float]

    @property
    def memory_proven(self) -> bool:
        return self.proven.startswith("oracle:")


@dataclass
class ScudoEmitInputs:
    """What the emitter needs from a Scudo run."""

    source_paths: Sequence[str]
    hits_path: str
    candidates_path: str
    oracle_path: Optional[str] = None
    oracle_config: Optional[Dict[str, Any]] = None
    pcap_path: Optional[str] = None
    resource_type: str = "tls-pcap"
    pcap_max_records: Optional[int] = None
    pcap_max_challenges: Optional[int] = None
    test_pcaps: Optional[Sequence[Optional[str]]] = None
    #: ``open_dump`` key material (bytes) for an encrypted run, plus the key FILES the
    #: in-process vol3 stack needs for the same captures.
    key_material: Optional[Dict[str, Any]] = None
    key_file: Optional[str] = None
    kem_key_file: Optional[str] = None
    diagnostics: List[Dict[str, Any]] = field(default_factory=list)


def _diagnostic(code: str, message: str, severity: str = "warning",
                **details: Any) -> Dict[str, Any]:
    return {"code": code, "severity": severity, "message": message, "details": details}


def _emit(on_progress: Optional[Callable[..., None]], event: str, **fields: Any) -> None:
    if on_progress is not None:
        on_progress(event, **fields)


def _check_cancelled(is_cancelled: Optional[Callable[[], bool]]) -> None:
    """Raise the producers' cancel signal (``CapabilityError(code="cancelled")``)."""
    if is_cancelled is not None and is_cancelled():
        from memdiver.core.service_errors import CapabilityError, ErrorCategory
        raise CapabilityError("cancelled", category=ErrorCategory.PRECONDITION,
                              code="cancelled")


# --------------------------------------------------------------------------- 1. run

def _labels_of(detail: str) -> Tuple[str, ...]:
    match = _PATH_RE.search(str(detail or ""))
    return tuple(p for p in match.group(1).split(",") if p) if match else ()


def run_plugin_on_msl(source_text: str, dump: Path, *, key_file: Optional[str] = None,
                      kem_key_file: Optional[str] = None) -> List[PluginRow]:
    """Every row (``--show-unverified``) of the plugin on one ``.msl``, in-process."""
    from memdiver.app.vol3_synth import _synth_msl_context, _synth_vol3_isolation
    from memdiver.engine import vol3_verify

    vol3_verify._require_volatility3()
    with _synth_vol3_isolation():
        ctx, layer, _bytes = _synth_msl_context(Path(dump), key_file, kem_key_file)
        plugin_cls = vol3_verify.load_plugin_class(
            source_text, vol3_verify._default_module_name(source_text))
        grid = vol3_verify._run_plugin(plugin_cls, ctx, layer,
                                       extra_config={"show_unverified": True})
        index = vol3_verify._column_index(grid)
        rows = vol3_verify._rows(grid)
    out = []
    for row in rows:
        score = row[index["StaticRatio"]]
        out.append(PluginRow(
            key=bytes.fromhex(str(row[index["KeyHex"]])),
            key_offset=int(row[index["KeyOffset"]]),
            block=int(row[index["PatternOffset"]]),
            labels=_labels_of(row[index["Detail"]]),
            proven=str(row[index["Proven"]]),
            score=float(score) if isinstance(score, (int, float)) else None))
    return out


# --------------------------------------------------------------------------- 2. check

def _pcap_for(index: int, dump: str, inputs: ScudoEmitInputs) -> Tuple[Optional[str], str]:
    """``(capture, how)`` for dump *index* of a pcap run."""
    if inputs.test_pcaps is not None and index < len(inputs.test_pcaps):
        given = inputs.test_pcaps[index]
        return (str(given), "explicit") if given else (None, "explicit none")
    stem = Path(dump)
    for suffix in (".pcap", ".pcapng"):
        beside = stem.with_suffix(suffix)
        if beside.is_file():
            return str(beside), "same stem"
    if index == 0 and inputs.pcap_path:
        return str(inputs.pcap_path), "run capture"
    return None, "none found"


def test_oracles(inputs: ScudoEmitInputs) -> Tuple[List[Optional[Verify]], List[Dict[str, Any]]]:
    """One ``verify(key) -> bool`` per dump (``None``: untested) and how each was paired."""
    from memdiver.engine.oracle import load_oracle, load_oracle_config

    paths = list(inputs.source_paths)
    if inputs.oracle_path:
        config = inputs.oracle_config
        if config is None:
            config = load_oracle_config(None)
        verify = load_oracle(inputs.oracle_path, config)
        name = Path(inputs.oracle_path).name
        return [verify] * len(paths), [{"oracle": name, "how": "run oracle"} for _ in paths]
    if not inputs.pcap_path and inputs.test_pcaps is None:
        return [None] * len(paths), [{"oracle": None, "how": "no oracle"} for _ in paths]
    from memdiver.app.tools_brute_force import _pcap_oracle_config, _pcap_oracle_trusted
    from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH

    oracles: List[Optional[Verify]] = []
    pairing: List[Dict[str, Any]] = []
    for index, dump in enumerate(paths):
        capture, how = _pcap_for(index, dump, inputs)
        pairing.append({"oracle": Path(capture).name if capture else None, "how": how})
        if capture is None:
            oracles.append(None)
            continue
        config = _pcap_oracle_config(capture, None, inputs.pcap_max_records,
                                     inputs.pcap_max_challenges, inputs.resource_type)
        try:
            oracles.append(load_oracle(BUILTIN_ORACLE_PATH, config,
                                       sandbox=not _pcap_oracle_trusted(config)))
        except Exception as exc:  # one broken capture leaves that dump untested
            inputs.diagnostics.append(_diagnostic(
                TEST_ORACLE_FAILED, f"{Path(dump).name}: the oracle for {Path(capture).name} "
                f"did not load ({exc})", dump=Path(dump).name))
            pairing[-1]["how"] += " (failed)"
            oracles.append(None)
    return oracles, pairing


def _checked(verify: Optional[Verify], keys: Sequence[bytes],
             cache: Dict[bytes, bool]) -> Dict[bytes, bool]:
    """``{key: oracle verdict}`` for *keys*, cached across passes."""
    out = {}
    for key in keys:
        if key not in cache:
            try:
                cache[key] = bool(verify(key)) if verify is not None else False
            except Exception as exc:  # an oracle error is "not proven", logged
                logger.warning("test oracle failed on a candidate: %s", exc)
                cache[key] = False
        out[key] = cache[key]
    return out


# --------------------------------------------------------------------------- report

def _dump_report(dump: str, role: str, pairing: Mapping[str, Any], rows: Sequence[PluginRow],
                 verdicts: Optional[Mapping[bytes, bool]]) -> Dict[str, Any]:
    """Per-dump counts over DISTINCT keys, per label and in total."""
    tested = verdicts is not None
    labels: Dict[str, Dict[str, Any]] = {}
    keys_memory: Dict[bytes, bool] = {}
    keys_labels: Dict[bytes, set] = {}
    for row in rows:
        keys_memory[row.key] = keys_memory.get(row.key, False) or row.memory_proven
        keys_labels.setdefault(row.key, set()).update(row.labels or ("?",))
    for key, memory in keys_memory.items():
        pcap = bool(verdicts.get(key)) if tested else False
        kind = ("both" if memory and pcap else "pcap_only" if pcap else
                "memory_only" if memory else "unverified")
        for label in sorted(keys_labels[key]):
            entry = labels.setdefault(label, {"candidates": 0, "both": 0, "pcap_only": 0,
                                              "memory_only": 0, "unverified": 0})
            entry["candidates"] += 1
            entry[kind] += 1
    totals = {kind: sum(e[kind] for e in labels.values())
              for kind in ("candidates", "both", "pcap_only", "memory_only", "unverified")}
    report = {"dump": Path(dump).name, "role": role, "tested": tested,
              "oracle": pairing.get("oracle"), "pairing": pairing.get("how"),
              "labels": labels, **totals,
              "memory_proven": totals["both"] + totals["memory_only"]}
    if tested:
        report["pcap_proven"] = totals["both"] + totals["pcap_only"]
    report["mask_ranks"] = _mask_ranks(rows, verdicts) if tested else {}
    return report


def _mask_ranks(rows: Sequence[PluginRow], verdicts: Mapping[bytes, bool]) -> Dict[str, int]:
    """Per label, the worst rank of an oracle-proven key among its label's candidates."""
    ranks: Dict[str, int] = {}
    for label in sorted({l for row in rows for l in row.labels}):
        scored = [(row.score if row.score is not None else -1.0, row.key)
                  for row in rows if label in row.labels]
        proven = [s for s, key in scored if verdicts.get(key)]
        if proven and any(row.score is not None for row in rows if label in row.labels):
            ranks[label] = max(1 + sum(1 for s, _k in scored if s > p) for p in proven)
    return ranks


def summarize(dumps: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Run-level totals of the per-dump reports."""
    tested = [d for d in dumps if d["tested"]]
    totals = {kind: sum(d[kind] for d in dumps)
              for kind in ("candidates", "both", "pcap_only", "memory_only", "unverified")}
    pcap = sum(d.get("pcap_proven", 0) for d in tested)
    held = [d for d in tested if d["role"] == "held_out"]
    held_pcap = sum(d.get("pcap_proven", 0) for d in held)
    return {"dumps": len(dumps), "tested": len(tested), **totals, "pcap_proven": pcap,
            "memory_recall": round(totals["both"] / pcap, 4) if pcap else None,
            "held_out_recall": (round(sum(d["both"] for d in held) / held_pcap, 4)
                                if held_pcap else None)}


def peer_diagnostics(dumps: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Untested dumps, keys only the oracle proved, peers with fewer keys than the reference."""
    out = []
    reference = next((d for d in dumps if d["role"] == "reference"), None)
    for d in dumps:
        if not d["tested"]:
            out.append(_diagnostic(PEER_UNTESTED, f"{d['dump']}: no oracle to test the plugin "
                                   f"({d['pairing']})", dump=d["dump"]))
            continue
        for label, entry in sorted(d["labels"].items()):
            if entry["pcap_only"]:
                out.append(_diagnostic(
                    PCAP_ONLY, f"{d['dump']}: {entry['pcap_only']} key(s) of {label} proven by "
                    f"the oracle but not from memory", dump=d["dump"], label=label))
        if reference is None or not reference["tested"] or d is reference:
            continue
        for label, entry in sorted(reference["labels"].items()):
            expected = entry["both"] + entry["pcap_only"]
            got = d["labels"].get(label, {})
            found = got.get("both", 0) + got.get("pcap_only", 0)
            if found < expected:
                out.append(_diagnostic(
                    PEER_MISSED, f"{d['dump']}: {found} oracle-proven key(s) of {label}, the "
                    f"reference has {expected}", dump=d["dump"], label=label,
                    found=found, expected=expected))
    return out


# --------------------------------------------------------------------------- 3. mask

def _pointer_spans(reader: Any, data: bytes, va: int) -> List[Tuple[int, int]]:
    """``(offset, 8)`` of every 8-byte-aligned word of *data* that points into a mapping.

    The top byte is cleared first (arm64 TBI tags never decide a pointer)."""
    import numpy as np

    from memdiver.engine.heap_block_consensus import _pointer_word_mask, pointer_ranges

    starts, ends, _source = pointer_ranges(reader)
    skip = (-va) % 8
    body = data[skip:]
    body = body[:len(body) // 8 * 8]
    if not len(starts) or not body:
        return []
    words = np.frombuffer(body, "<u8") & np.uint64(0x00FF_FFFF_FFFF_FFFF)
    mask = _pointer_word_mask(words, np.asarray(starts), np.asarray(ends))
    return [(skip + 8 * int(i), 8) for i in np.flatnonzero(mask)]


def learn_masks(sites: Sequence[Any], dumps: Sequence[str],
                rows_by_dump: Sequence[Sequence[PluginRow]],
                verdicts_by_dump: Sequence[Optional[Mapping[bytes, bool]]],
                key_material: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """``{signature: mask tokens}`` from blocks with an oracle-proven key in >= 2 dumps."""
    from memdiver.architect.vol3_recipe import _wildcard_key_derived
    from memdiver.architect.vol3_recipe_scudo import _read_va, learn_mask
    from memdiver.core.dump_source import open_dump

    labels = {k["label"]: site for site in sites for k in site.keys}
    wanted: Dict[str, List[Tuple[int, int, bytes]]] = {}  # signature -> (dump, block, key)
    for index, (rows, verdicts) in enumerate(zip(rows_by_dump, verdicts_by_dump)):
        for row in rows if verdicts else ():
            for label in row.labels:
                site = labels.get(label)
                if site is not None and verdicts.get(row.key):
                    wanted.setdefault(site.signature, []).append((index, row.block, row.key))
    masks: Dict[str, str] = {}
    for site in sites:
        found = wanted.get(site.signature, [])
        if len({dump for dump, _b, _k in found}) < 2:
            continue
        instances, wildcards, keys = [], [], []
        for dump_index in sorted({dump for dump, _b, _k in found}):
            with open_dump(Path(dumps[dump_index]), **(key_material or {})) as source:
                reader = source.get_reader()
                for _d, block, key in (f for f in found if f[0] == dump_index):
                    data = _read_va(source, block, site.size)
                    if data is None:
                        continue
                    spans = [(int(k["offset"]), int(k["length"])) for k in site.keys]
                    spans += _pointer_spans(reader, data, block)
                    instances.append(data)
                    wildcards.append(spans)
                    keys.append(key)
        tokens = learn_mask(instances, site.size, wildcards)
        if tokens is None:
            continue
        static = [t != "??" for t in tokens.split()]
        _wildcard_key_derived(instances, static, keys)
        values = tokens.split()
        masks[site.signature] = " ".join(v if keep else "??" for v, keep in zip(values, static))
    return masks


# --------------------------------------------------------------------------- emitter

def _vol_command(plugin_path: Path, class_name: str) -> str:
    """The stock ``vol`` call: MemDiver's plugin dir (the ``.msl`` layer) and the plugin's.

    Volatility separates ``-p`` entries with ``;``."""
    return (f'vol -p "$(memdiver vol3 plugin-dir);{plugin_path.parent}" -f <dump.msl> '
            f"{plugin_path.stem}.{class_name}")


def _run_all(source_text: str, inputs: ScudoEmitInputs,
             on_progress: Optional[Callable[..., None]],
             is_cancelled: Optional[Callable[[], bool]], pct: Tuple[float, float],
             label: str) -> List[List[PluginRow]]:
    rows = []
    count = len(inputs.source_paths)
    for index, dump in enumerate(inputs.source_paths):
        _check_cancelled(is_cancelled)
        _emit(on_progress, "progress", stage=_STAGE,
              pct=pct[0] + (pct[1] - pct[0]) * index / max(count, 1),
              msg=f"{label}: plugin on {Path(dump).name} ({index + 1}/{count})")
        rows.append(run_plugin_on_msl(source_text, Path(dump), key_file=inputs.key_file,
                                      kem_key_file=inputs.kem_key_file))
    return rows


def emit_scudo_plugin(inputs: ScudoEmitInputs, *, name: str, output_dir: Path,
                      description: str = "", test: bool = True, mask: bool = True,
                      on_progress: Optional[Callable[..., None]] = None,
                      is_cancelled: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Learn, write and test the plugin; return the emit-stage record.

    The record holds ``template`` (``scudo_block``), ``plugin_path``, ``recipe_path``,
    ``test_path``, ``sites``, ``test`` (run-level totals), ``vol_command`` and
    ``diagnostics``; ``files`` lists ``(artifact kind, path)`` to register. Key bytes are
    in none of them.
    """
    from memdiver.architect.vol3_recipe import emit as emit_recipe
    from memdiver.architect.vol3_recipe_scudo import recipe_from_scudo_hits

    if not inputs.source_paths:
        raise ValueError("a Scudo plugin needs at least the reference dump")
    output_dir = Path(output_dir)
    reference = inputs.source_paths[0]
    _emit(on_progress, "stage_start", stage=_STAGE, pct=0.0, msg=f"template={EMIT_TEMPLATE}")
    recipe, extras = recipe_from_scudo_hits(
        reference, inputs.hits_path, inputs.candidates_path, name=name,
        description=description, key_material=inputs.key_material)
    diagnostics = list(extras["diagnostics"])
    sites = extras["sites"]
    written = emit_recipe(recipe, None, output_dir)
    _emit(on_progress, "progress", stage=_STAGE, pct=0.1,
          msg=f"learned {len(sites)} site(s): " + ", ".join(s.signature for s in sites))
    record: Dict[str, Any] = {"template": EMIT_TEMPLATE, "plugin_path": str(written.path),
                              "recipe_path": str(written.path.with_name(
                                  f"{written.path.stem}.recipe.json")),
                              "test_path": None, "sites": [s.summary() for s in sites],
                              "test": None,
                              "vol_command": _vol_command(written.path, recipe.class_name)}
    if test:
        oracles, pairing = test_oracles(inputs)
        cache_by_dump: List[Dict[bytes, bool]] = [{} for _ in oracles]
        rows = _run_all(written.source, inputs, on_progress, is_cancelled, (0.1, 0.5), "test")
        verdicts = [_checked(o, sorted({r.key for r in dump_rows}), cache) if o else None
                    for o, dump_rows, cache in zip(oracles, rows, cache_by_dump)]
        masks = (learn_masks(sites, inputs.source_paths, rows, verdicts, inputs.key_material)
                 if mask else {})
        if masks:
            recipe, extras = recipe_from_scudo_hits(
                reference, inputs.hits_path, inputs.candidates_path, name=name,
                description=description, key_material=inputs.key_material, masks=masks,
                sites=sites, key_ids=extras["key_ids"])
            written = emit_recipe(recipe, None, output_dir)
            record["sites"] = [s.summary() for s in extras["sites"]]
            rows = _run_all(written.source, inputs, on_progress, is_cancelled, (0.5, 0.9),
                            "final")
            verdicts = [_checked(o, sorted({r.key for r in dump_rows}), cache) if o else None
                        for o, dump_rows, cache in zip(oracles, rows, cache_by_dump)]
        dumps = [_dump_report(path, "reference" if i == 0 else "held_out", pairing[i],
                              rows[i], verdicts[i])
                 for i, path in enumerate(inputs.source_paths)]
        diagnostics.extend(inputs.diagnostics)
        diagnostics.extend(peer_diagnostics(dumps))
        test_doc = {"version": SCUDO_TEST_VERSION, "plugin": written.path.name,
                    "reference": Path(reference).name, "masked": bool(masks),
                    "summary": summarize(dumps), "dumps": dumps,
                    "sites": record["sites"], "diagnostics": diagnostics}
        test_path = written.path.with_name(f"{written.path.stem}_test.json")
        test_path.write_text(json.dumps(test_doc, indent=1, sort_keys=True) + "\n",
                             encoding="utf-8")
        record["test_path"] = str(test_path)
        record["test"] = test_doc["summary"]
        record["test_dumps"] = [{k: d.get(k) for k in TEST_DUMP_FIELDS} for d in dumps]
    record["diagnostics"] = diagnostics
    record["files"] = [(kind, path) for kind, path in zip(
        ARTIFACT_KINDS, (record["plugin_path"], record["recipe_path"], record["test_path"]))
        if path]
    _emit(on_progress, "stage_end", stage=_STAGE, pct=1.0,
          msg=_end_message(record))
    return record


NO_HITS = "scudo.plugin.no_hits"
#: Where the emit stage writes, relative to the run's artifact directory.
EMIT_DIR = "emit_plugin"


def verified_hits(hits_path: str) -> List[Dict[str, Any]]:
    """The hits of *hits_path* (``[]`` for a missing or empty ``hits.json``)."""
    try:
        doc = json.loads(Path(hits_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [h for h in doc.get("hits", []) if isinstance(h, dict)]


def emit_scudo_from_run(*, source_paths: Sequence[str], hits_path: str,
                        candidates_path: str, emit_params: Mapping[str, Any],
                        artifact_dir: Path, oracle_path: Optional[str] = None,
                        oracle_config: Optional[Dict[str, Any]] = None,
                        pcap_path: Optional[str] = None,
                        pcap_max_records: Optional[int] = None,
                        pcap_max_challenges: Optional[int] = None,
                        key_inputs: Optional[Mapping[str, Optional[str]]] = None,
                        on_progress: Optional[Callable[..., None]] = None,
                        is_cancelled: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """The emit stage of a Scudo pipeline run (``HeapMethodSpec.emitter``).

    Writes into ``<artifact_dir>/emit_plugin``. A run without a verified hit gets
    a ``skipped`` record with the refusal ``scudo.plugin.no_hits`` and no file.
    *emit_params* carries ``name``, ``description`` and ``test_pcaps``. The name is
    made a Python identifier first (``chatgpt_Load-Cpu`` -> ``chatgpt_Load_Cpu``), as
    the positional emit does: the recipe refuses anything else, and only after the
    whole memory proof.
    """
    from memdiver.architect.vol3_recipe import recipe_name_for

    name = recipe_name_for(str(emit_params.get("name") or "").strip() or "memdiver_plugin")
    if not verified_hits(hits_path):
        message = "no verified hit to learn a Scudo plugin from"
        _emit(on_progress, "stage_end", stage=_STAGE, pct=1.0, msg=message,
              extra={"skipped": True, "template": EMIT_TEMPLATE})
        return {"template": EMIT_TEMPLATE, "skipped": True, "plugin_path": None,
                "refusal": {"code": NO_HITS, "message": message}, "files": []}
    from memdiver.app.key_material import key_material_kwargs

    keys = dict(key_inputs or {})
    inputs = ScudoEmitInputs(
        source_paths=list(source_paths), hits_path=str(hits_path),
        candidates_path=str(candidates_path),
        oracle_path=str(oracle_path) if oracle_path else None, oracle_config=oracle_config,
        pcap_path=pcap_path, pcap_max_records=pcap_max_records,
        pcap_max_challenges=pcap_max_challenges,
        test_pcaps=emit_params.get("test_pcaps"),
        key_material=key_material_kwargs(**keys) if keys else None,
        key_file=keys.get("key_file"), kem_key_file=keys.get("kem_key_file"))
    return emit_scudo_plugin(inputs, name=name, output_dir=Path(artifact_dir) / EMIT_DIR,
                             description=str(emit_params.get("description") or ""),
                             on_progress=on_progress, is_cancelled=is_cancelled)


def _end_message(record: Mapping[str, Any]) -> str:
    test = record.get("test")
    if not test:
        return f"wrote {Path(record['plugin_path']).name} (not tested)"
    recall = test.get("memory_recall")
    return (f"wrote {Path(record['plugin_path']).name}: {test['both']} key(s) proven from "
            f"memory and by the oracle, {test['pcap_only']} by the oracle only, "
            f"{test['memory_only']} from memory only"
            + (f" (recall {recall:.0%})" if recall is not None else ""))


__all__ = ["ARTIFACT_KINDS", "EMIT_DIR", "EMIT_TEMPLATE", "NO_HITS", "PCAP_ONLY", "PEER_MISSED", "PEER_UNTESTED",
           "PluginRow", "SCUDO_TEST_VERSION", "ScudoEmitInputs", "TEST_ORACLE_FAILED",
           "emit_scudo_from_run", "emit_scudo_plugin", "learn_masks", "peer_diagnostics", "run_plugin_on_msl",
           "summarize", "test_oracles", "verified_hits"]
