"""``discover_keys``: the blind run -- differential, memory-only oracle, proven keys, plugin.

One call from a sibling group of an image (or N dumps) to keys PROVEN without ground truth:

1. **Differential.** :func:`memdiver.app.tools_sibling_diff.sibling_diff_result` ranks the
   candidate regions of the group with every member's VA (``members[].va`` / ``va_last``);
   N ``.msl`` / ``.mdview`` dumps get the same rows from the same consensus + ranking +
   region-to-member-VA code (``_build`` / ``_rank`` / ``_labelled``, ``cm.slab_to_va``).
2. **Candidates** from ``differential`` (key-sized windows of the ranked regions,
   :func:`memdiver.engine.candidate_oracle.candidate_sweep`) and/or ``keyscan`` (block K:
   ``vol3plugins/linux/secrets/keyscan.scan`` over each member's memory, the AES / ChaCha20
   keys whose own stored state re-computes from them). Default: both.
3. **Oracle.** An explicit ``oracle_kind`` / ``oracle_params`` (``derived-state`` -> that
   chain; ``packet-residue`` -> the default derived-state chains plus residue; any other
   format -> that one oracle, with its sample), else
   :func:`memdiver.app.oracle_autoconfig.suggest_format_oracle` on the first member: the
   default derived-state chains, the suggestion's memory-only ``alternatives`` (extra
   derived-state chains; ``packet-residue`` turns residue on unless ``residue=False``) and
   the primary format when a sample was found (a gocryptfs daemon's vault from the image's
   page cache). Every window is checked ONLY against the memory of the member it came from.
4. **Result** per member: the proven keys (VA, length, chain + oracle detail, role label,
   region rank, sources, key kind), what was tested, plus the group's key slots (the same
   ``rank+offset/length`` and key kind in several members: "the same key"), J2's agreement
   signal and the low-entropy flag, and a group verdict ``recovered`` / ``none_proven`` /
   ``inconclusive`` (a budget ran out, keyscan stopped or a member had no memory).
5. **Synthesis** (``synthesize=True``): the members with a proven key, minus the held-out
   one, learn; :func:`memdiver.app.vol3_synth.synthesize_vol3_plugin` gets one key per
   learner (``key_hex=[...]``, or ``keys=[...]`` for several slots), ``prove_pids=[held
   out]`` and ``locator="auto"``. Labels need no ground truth: the kind from the proving
   chain (``aes`` -> ``enc``, ``hmac`` -> ``mac``, 64-byte ChaCha -> ``enc``; residue's own
   ``enc``/``mac`` role) numbered in rank order (``enc_1``, ``mac_1``, ...; no structure or
   residue mode here names a direction). Fewer than two learners, or no slot proven in
   every learner, is a named refusal in ``synthesis`` (the discovery is kept).

Key bytes never leave this module unless asked (``include_keys``): rows carry ``key_id``
(sha256 prefix) and ``fingerprint`` (first 4 bytes + length).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult
from memdiver.engine import candidate_oracle as co

SOURCE_DIFFERENTIAL, SOURCE_KEYSCAN = "differential", "keyscan"
SOURCES: Tuple[str, ...] = (SOURCE_DIFFERENTIAL, SOURCE_KEYSCAN)
VERDICT_RECOVERED, VERDICT_NONE, VERDICT_INCONCLUSIVE = "recovered", "none_proven", "inconclusive"
#: Ranked candidate regions taken from the differential (the sweep budget bounds the work).
DEFAULT_TOP = 1000
MIN_LEARNERS = 2
KIND_ENC, KIND_MAC, KIND_KEY = co.KIND_ENC, co.KIND_MAC, co.KIND_KEY
#: The vault daemons whose page-cache sample ``suggest_format_oracle`` can recover.
VAULT_DAEMONS = frozenset({"gocryptfs"})
_KEYSCAN_ORACLE = {"aes": ("derived-state", {"chain": "aes"}),
                   "chacha20": ("derived-state", {"chain": "chacha20-keystream"})}

Progress = Optional[Callable[[float, str], None]]


def _invalid(message: str, code: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT, code=code)


# --------------------------------------------------------------------------- inputs


@dataclass
class Member:
    """One member of the run: its id in the differential (``pid``) and its memory's path."""

    pid: int
    path: str
    comm: Optional[str] = None
    process_pid: Optional[int] = None


@dataclass
class Differential:
    rows: Dict[str, Any]          # the candidate_sweep input: {"candidates", "members"}
    members: List[Member]
    info: Dict[str, Any]          # what the payload reports about the differential
    image: Optional[str] = None


def _checked_sources(sources: Sequence[str]) -> Tuple[str, ...]:
    chosen = tuple(dict.fromkeys(str(s) for s in sources))
    unknown = [s for s in chosen if s not in SOURCES]
    if not chosen or unknown:
        raise _invalid(f"sources must be a non-empty subset of {list(SOURCES)}; got "
                       f"{list(sources)}", "discover.invalid_sources")
    return chosen


def _image_differential(image_path: str, selector: Dict[str, Any],
                        options: Dict[str, Any]) -> Differential:
    from memdiver.app.tools_sibling_diff import sibling_diff_result
    payload = sibling_diff_result(image_path, **selector, **options).payload
    members = [Member(int(m["pid"]), str(m["view_path"]), m.get("comm"), int(m["pid"]))
               for m in payload["members"]]
    return Differential(_sweep_input(payload["candidates"], members),
                        members, _diff_info(payload, "image"), payload["image"])


def _dumps_differential(dump_paths: Sequence[str], align_by: str, propagate: bool,
                        top: int) -> Differential:
    """The sibling-diff ranking and member VAs over N dumps (member id = dump index)."""
    from memdiver.app import tools_sibling_diff as sd
    from memdiver.core.image import sibling_diff as rules
    rules.validate_align_by(align_by)
    started = time.perf_counter()
    cm = sd._build(list(dump_paths), align_by, "all", propagate)
    ids = list(range(len(dump_paths)))
    index = rules.ShareClassIndex([[] for _ in ids])
    rows = sd._labelled(sd._rank(cm, sd._non_invariant_classes()), cm, ids, index, False)
    members = [Member(i, str(p), None, _view_pid(p)) for i, p in zip(ids, dump_paths)]
    info = {"mode": "dumps", "alignment": cm.alignment_report.to_dict(),
            "num_candidates": len(rows), "seconds": round(time.perf_counter() - started, 3)}
    return Differential(_sweep_input(rows[:top], members), members, info)


def _view_pid(path: Any) -> Optional[int]:
    """The process pid of a ``.mdview`` process view, else None."""
    from memdiver.core.image.view_descriptor import SUFFIX, ViewDescriptor
    if Path(path).suffix != SUFFIX:
        return None
    try:
        pid = ViewDescriptor.read(Path(path)).pid
    except (OSError, ValueError):
        return None
    return None if pid is None else int(pid)


def _sweep_input(candidates: Sequence[Dict[str, Any]],
                 members: Sequence[Member]) -> Dict[str, Any]:
    return {"candidates": list(candidates), "members": [{"pid": m.pid} for m in members]}


def _diff_info(payload: Mapping[str, Any], mode: str) -> Dict[str, Any]:
    keep = ("image", "capture_id", "isf", "selector", "group", "regime", "frames",
            "alignment", "num_candidates", "taxonomy_counts", "timings")
    return {"mode": mode, **{k: payload[k] for k in keep if k in payload}}


def _member_runs(path: str) -> List[Tuple[int, bytes]]:
    """The member's readable memory as ``[(va, bytes)]`` (read once, shared by both sources)."""
    from memdiver.core.dump_source import open_dump
    source = open_dump(Path(path))
    source.open()
    try:
        return [(int(va), bytes(data)) for va, _length, data in source.iter_ranges()]
    finally:
        source.close()


# --------------------------------------------------------------------------- oracle


@dataclass
class OracleChoice:
    """The sweep's chains + residue, and what the payload says about how they were chosen."""

    chains: List[co.Chain]
    residue: Optional[Dict[str, Any]] = None   # packet-residue params when residue is on
    sample_paths: Dict[str, str] = field(default_factory=dict)  # chain label -> sample
    info: Dict[str, Any] = field(default_factory=dict)


def _sample_chain(kind: str, params: Mapping[str, Any], sample_path: Optional[str]) -> co.Chain:
    sample = b""
    if sample_path:
        from memdiver.engine.resources.format_oracle import load_format_sample
        try:
            sample = load_format_sample(kind, sample_path)
        except ValueError as exc:
            raise _invalid(str(exc), "discover.bad_oracle_sample") from None
    return co.Chain(kind, kind, dict(params), sample)


def _explicit_oracle(kind: str, params: Mapping[str, Any], sample_path: Optional[str],
                     residue: Optional[bool]) -> OracleChoice:
    info = {"source": "explicit", "kind": kind, "params": dict(params)}
    if kind == co.DERIVED_STATE:
        names = (params["chain"],) if params.get("chain") else co.DEFAULT_CHAINS
        return OracleChoice([co.derived_chain(str(n)) for n in names],
                            _residue_params(residue, None), info=info)
    if kind == co.PACKET_RESIDUE:
        return OracleChoice([co.derived_chain(n) for n in co.DEFAULT_CHAINS],
                            dict(params) if residue is not False else None, info=info)
    chain = _sample_chain(kind, params, sample_path)
    return OracleChoice([chain], _residue_params(residue, None),
                        {chain.label: sample_path} if sample_path else {}, info)


def _residue_params(residue: Optional[bool],
                    suggested: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """``residue``: True -> on (suggested params or ssh), False -> off, None -> suggestion."""
    if residue is False:
        return None
    if residue is True:
        return dict(suggested or co.DEFAULT_RESIDUE_PARAMS)
    return dict(suggested) if suggested is not None else None


def _suggested_oracle(first_path: str, image_sample: bool, work_dir: Optional[str],
                      residue: Optional[bool]) -> OracleChoice:
    from memdiver.app.oracle_autoconfig import suggest_format_oracle
    suggestion, reason = suggest_format_oracle(first_path, image_sample=image_sample,
                                               work_dir=work_dir)
    names = list(co.DEFAULT_CHAINS)
    residue_suggested: Optional[Dict[str, Any]] = None
    for alt in suggestion.alternatives if suggestion else ():
        if alt["kind"] == co.DERIVED_STATE and alt["params"].get("chain") not in names:
            names.append(str(alt["params"]["chain"]))
        elif alt["kind"] == co.PACKET_RESIDUE and residue_suggested is None:
            residue_suggested = dict(alt["params"])
    choice = OracleChoice([co.derived_chain(n) for n in names],
                          _residue_params(residue, residue_suggested),
                          info={"source": "suggested" if suggestion else "default",
                                "reason": reason,
                                "suggestion": suggestion.to_dict() if suggestion else None})
    if suggestion is not None and suggestion.sample_path:
        chain = _sample_chain(suggestion.kind, suggestion.params, suggestion.sample_path)
        choice.chains.append(chain)
        choice.sample_paths[chain.label] = suggestion.sample_path
    return choice


# --------------------------------------------------------------------------- keyscan


def _keyscan(runs: Sequence[Tuple[int, bytes]],
             deadline: Optional[float]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Block K's scan over one member's runs, primitives injected as the plugin does."""
    from memdiver.vol3plugins.linux.secrets import aes, chacha, chacha_state_proof
    from memdiver.vol3plugins.linux.secrets import keyscan as scanner
    return scanner.scan(runs, aes=aes, chacha=chacha, chacha_proof=chacha_state_proof,
                        deadline=deadline)


def _region_at(pid: int, va: int, length: int,
               candidates: Sequence[Mapping[str, Any]]) -> Optional[Tuple[int, int]]:
    """``(rank, offset)`` of the candidate region holding ``[va, va+length)`` in *pid*."""
    for row in candidates:
        member = next((m for m in row.get("members") or () if int(m["pid"]) == pid), None)
        start = None if member is None else member.get("va")
        if start is not None and start <= va and va + length <= start + int(row["length"]):
            return int(row["rank"]), va - int(start)
    return None


def _keyscan_row(hit: Mapping[str, Any], pid: int,
                 candidates: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    from memdiver.vol3plugins.memdiver.keyscan import fingerprint, stored_form
    key = stored_form(dict(hit))           # the bytes as memory holds them
    va, algorithm = int(hit["va"]), str(hit["algorithm"])
    region = _region_at(pid, va, len(key), candidates)
    rank, offset = region if region is not None else (None, None)
    entropy = co.entropy_bits(key)
    where = "r%d+%d" % region if region is not None else "va"
    return {"rank": rank, "offset": offset, "va": va, "va_hex": hex(va), "length": len(key),
            "chain": "ks:" + algorithm, "kind": SOURCE_KEYSCAN, "stage": SOURCE_KEYSCAN,
            "outcome": "keyscan:" + str(hit["proof"]), "detail": str(hit["detail"]),
            "role": "ks:%s@%s/%d" % (algorithm, where, len(key)), "key_id": co.key_id(key),
            "entropy": round(entropy, 3), "low_entropy": entropy < co.LOW_ENTROPY_BITS,
            "encoding": hit.get("encoding"), "_key": key,
            # The plugins' order (memdiver.keyscan / memdiver.ssh); _annotate shows it.
            "fingerprint_natural": fingerprint(bytes(hit["key"]))}


def _keyscan_member(runs: Sequence[Tuple[int, bytes]], pid: int,
                    candidates: Sequence[Mapping[str, Any]],
                    budget_s: Optional[float]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    deadline = None if budget_s is None else time.monotonic() + budget_s
    hits, stats = _keyscan(runs, deadline)
    live = [h for h in hits if h["proof"] == "proven" and not h["test_vector"]]
    summary = {k: stats.get(k) for k in ("bytes_scanned", "bytes_total", "seconds",
                                         "complete", "stopped", "keys", "skipped")}
    return [_keyscan_row(h, pid, candidates) for h in live], summary


# --------------------------------------------------------------------------- per member


def _key_kind(row: Mapping[str, Any]) -> str:
    """enc / mac / key from the proving chain (residue: its own role); the sweep's rule."""
    return co.proof_kind(row)


def _merge_keyscan(proven: List[Dict[str, Any]], scanned: Sequence[Dict[str, Any]]) -> None:
    """Add keyscan rows; one at the VA of an existing proof with the same bytes joins it."""
    for row in scanned:
        same = next((p for p in proven if p["va"] == row["va"] and p["_key"] == row["_key"]),
                    None)
        if same is not None:
            same["sources"].append(SOURCE_KEYSCAN)
            same.setdefault("keyscan_detail", row["detail"])
            same.setdefault("fingerprint_natural", row["fingerprint_natural"])
        else:
            proven.append(dict(row, sources=[SOURCE_KEYSCAN]))


def _annotate(proven: List[Dict[str, Any]]) -> None:
    """Key kind, fingerprint, and ``schedule_of``: a longer proof whose bytes START with a
    shorter proof at the same VA (an AES schedule led by its key) names that key.

    ``fingerprint`` is in the key's natural byte order, as the vol plugins print it; a
    keyscan key held word-swapped also gets ``fingerprint_stored`` (memory's order)."""
    from memdiver.vol3plugins.memdiver.keyscan import fingerprint
    for row in proven:
        row["key_kind"] = _key_kind(row)
        stored = fingerprint(row["_key"])
        row["fingerprint"] = row.pop("fingerprint_natural", None) or stored
        if row["fingerprint"] != stored:
            row["fingerprint_stored"] = stored
        shorter = [p for p in proven if p["va"] == row["va"] and p["length"] < row["length"]
                   and row["_key"].startswith(p["_key"])]
        row["schedule_of"] = min(shorter, key=lambda p: p["length"])["role"] if shorter else None


def _member_report(member: Member, swept: Dict[str, Any], scanned: Optional[List[Dict[str, Any]]],
                   keyscan_stats: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    proven = [dict(row, sources=[SOURCE_DIFFERENTIAL], _key=bytes.fromhex(row["key_hex"]))
              for row in swept.get("proven", ())]
    if scanned is not None:
        _merge_keyscan(proven, scanned)
    _annotate(proven)
    report = {k: v for k, v in swept.items() if k != "proven"}
    report.update(pid=member.pid, path=member.path, comm=member.comm,
                  process_pid=member.process_pid, proven=proven, keyscan=keyscan_stats)
    report["keys"] = len(_keys_of(report))
    return report


def _keys_of(member: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The member's distinct proven keys (schedules led by a proven key left out)."""
    return [row for row in member.get("proven", ()) if row.get("schedule_of") is None]


# --------------------------------------------------------------------------- group


def _slot(row: Mapping[str, Any]) -> Optional[Tuple[int, int, int, str]]:
    if row.get("rank") is None:
        return None
    return int(row["rank"]), int(row["offset"]), int(row["length"]), str(row["key_kind"])


def key_slots(members: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Proven keys grouped across members by ``(rank, offset, length, key kind)``."""
    slots: Dict[Tuple[int, int, int, str], Dict[int, Dict[str, Any]]] = {}
    for member in members:
        for row in _keys_of(member):
            slot = _slot(row)
            if slot is not None:
                slots.setdefault(slot, {}).setdefault(int(member["pid"]), row)
    out = []
    for slot in sorted(slots):
        rows = slots[slot]
        distinct = len({r["key_id"] for r in rows.values()})
        out.append({"slot": "%s@r%d+%d/%d" % (slot[3], slot[0], slot[1], slot[2]),
                    "rank": slot[0], "offset": slot[1], "length": slot[2],
                    "key_kind": slot[3], "pids": sorted(rows), "distinct_keys": distinct,
                    "agreed": len(rows) >= co.AGREEMENT_MIN_MEMBERS
                    and distinct >= co.AGREEMENT_MIN_MEMBERS,
                    "low_entropy": any(r["low_entropy"] for r in rows.values()),
                    "chains": sorted({r["chain"] for r in rows.values()})})
    return out


def group_verdict(members: Sequence[Mapping[str, Any]]) -> Tuple[str, str]:
    """``recovered`` (a proven key that is not low-entropy), else ``inconclusive`` when a
    budget ran out / keyscan stopped / a member had no memory / no member tested a single
    window, else ``none_proven``."""
    if any(not row["low_entropy"] for m in members for row in _keys_of(m)):
        return VERDICT_RECOVERED, "a key was proven by an oracle from memory alone"
    short = [str(m["pid"]) for m in members if m.get("budget_exhausted")
             or isinstance(m.get("skipped"), str)   # "no memory" (a count dict otherwise)
             or (m.get("keyscan") or {}).get("complete") is False]
    if short:
        return VERDICT_INCONCLUSIVE, ("nothing proven, and the budget ran out or memory was "
                                      "missing for member(s) %s" % ", ".join(short))
    if members and not any(_windows_tested(m) for m in members):
        usable = ", ".join("%s: %s" % (m["pid"], m.get("regions_usable", "?")) for m in members)
        return VERDICT_INCONCLUSIVE, ("nothing proven, and no candidate window was tested in "
                                      "any member (regions usable per member: %s)" % usable)
    return VERDICT_NONE, "every window was verified and none was proven"


def _windows_tested(member: Mapping[str, Any]) -> int:
    """Windows the member's oracle chains tested; a member without chain stats counts as
    tested (unknown), so a report shape this does not know keeps the old verdict."""
    chains = member.get("chains")
    if not isinstance(chains, Mapping):
        return 1
    return sum(int((stats or {}).get("windows") or 0) for stats in chains.values())


# --------------------------------------------------------------------------- synthesis


def _refusal(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    return {"status": "refused", "code": code, "reason": message, **extra}


def _learners(members: Sequence[Mapping[str, Any]],
              held_out: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    return [m for m in members if m["pid"] != held_out["pid"] and _keys_of(m)]


def _held_out(members: Sequence[Mapping[str, Any]], hold_out: Optional[int]) -> Mapping[str, Any]:
    if hold_out is None:
        return members[-1]
    found = next((m for m in members if hold_out in (m["pid"], m.get("process_pid"))), None)
    if found is None:
        raise _invalid(f"hold_out {hold_out} is not a member", "discover.invalid_hold_out")
    return found


def _entry_oracle(row: Mapping[str, Any], choice: OracleChoice) -> Dict[str, Any]:
    if row["chain"].startswith("ks:"):
        kind, params = _KEYSCAN_ORACLE[row["chain"][3:]]
        return {"kind": kind, "params": dict(params)}
    chain = next(c for c in choice.chains + _residue_chains(choice) if c.label == row["chain"])
    spec: Dict[str, Any] = {"kind": chain.kind, "params": dict(chain.params)}
    if chain.label in choice.sample_paths:
        spec["sample_path"] = choice.sample_paths[chain.label]
    return spec


def _residue_chains(choice: OracleChoice) -> List[co.Chain]:
    return [co.residue_chain(choice.residue)] if choice.residue is not None else []


def synthesis_entries(learners: Sequence[Mapping[str, Any]], slots: Sequence[Dict[str, Any]],
                      choice: OracleChoice) -> Tuple[List[Dict[str, Any]], List[str]]:
    """One labelled entry per slot proven in EVERY learner (low-entropy slots left out)."""
    entries, left_out, counters = [], [], {KIND_ENC: 0, KIND_MAC: 0, KIND_KEY: 0}
    pids = {int(m["pid"]) for m in learners}
    for slot in slots:
        if not pids <= set(slot["pids"]) or slot["low_entropy"]:
            left_out.append(slot["slot"])
            continue
        rows = [next(r for r in _keys_of(m) if _slot(r) == _slot_of(slot)) for m in learners]
        counters[slot["key_kind"]] += 1
        entries.append({"label": "%s_%d" % (slot["key_kind"], counters[slot["key_kind"]]),
                        "slot": slot["slot"], "_keys": [r["_key"].hex() for r in rows],
                        "oracle": _entry_oracle(rows[0], choice)})
    return entries, left_out


def _slot_of(slot: Mapping[str, Any]) -> Tuple[int, int, int, str]:
    return slot["rank"], slot["offset"], slot["length"], slot["key_kind"]


def _synth_call(entries: Sequence[Dict[str, Any]], learners: Sequence[Mapping[str, Any]],
                held_out: Mapping[str, Any], name: str, options: Mapping[str, Any]) -> Any:
    from memdiver.app import vol3_synth
    kwargs: Dict[str, Any] = dict(options, dump_paths=[m["path"] for m in learners],
                                  name=name, locator=vol3_synth.LOCATOR_AUTO)
    if held_out.get("process_pid") is not None:
        kwargs["prove_pids"] = [held_out["process_pid"]]
    if len(entries) == 1:
        oracle = entries[0]["oracle"]
        kwargs.update(key_hex=list(entries[0]["_keys"]), key_label=entries[0]["label"],
                      oracle_kind=oracle["kind"], oracle_params=oracle["params"])
        if oracle.get("sample_path"):
            kwargs["oracle_sample_path"] = oracle["sample_path"]
    else:
        kwargs["keys"] = [{"label": e["label"], "key_hex": list(e["_keys"]),
                           "oracles": [e["oracle"]]} for e in entries]
    return vol3_synth.synthesize_vol3_plugin(**kwargs)


def _synthesize(members: Sequence[Mapping[str, Any]], slots: Sequence[Dict[str, Any]],
                choice: OracleChoice, name: str, hold_out: Optional[int],
                options: Mapping[str, Any]) -> Dict[str, Any]:
    held = _held_out(members, hold_out)
    learners = _learners(members, held)
    if len(learners) < MIN_LEARNERS:
        return _refusal("discover.too_few_learners",
                        f"{len(learners)} member(s) besides the held-out pid {held['pid']} "
                        f"have a proven key; synthesis needs >= {MIN_LEARNERS}",
                        held_out=held["pid"], learners=[m["pid"] for m in learners])
    entries, left_out = synthesis_entries(learners, slots, choice)
    if not entries:
        return _refusal("discover.no_common_key", "no key slot is proven in every learner",
                        held_out=held["pid"], learners=[m["pid"] for m in learners],
                        left_out=left_out)
    result = _synth_call(entries, learners, held, name, options)
    return {"status": "done", "held_out": held["pid"],
            "learners": [m["pid"] for m in learners], "left_out": left_out,
            "labels": [{"label": e["label"], "slot": e["slot"], "oracle": e["oracle"]}
                       for e in entries],
            "result": {k: v for k, v in dict(result).items() if k != "source"}}


# --------------------------------------------------------------------------- entry point


def _check_cancel(is_cancelled: Optional[Callable[[], bool]]) -> None:
    if is_cancelled is not None and is_cancelled():
        from memdiver.engine.progress import Cancelled
        raise Cancelled()


def _report(on_progress: Progress, fraction: float, message: str) -> None:
    if on_progress is not None:
        on_progress(max(0.0, min(1.0, fraction)), message)


def _sweep_one(member: Member, diff: Differential, plan: Optional[co.SweepPlan],
               want_keyscan: bool, budget_s: Optional[float]) -> Dict[str, Any]:
    runs = _member_runs(member.path)
    one = {"candidates": diff.rows["candidates"], "members": [{"pid": member.pid}]}
    swept = (co.candidate_sweep(one, {member.pid: runs}, plan)["members"][0] if plan
             else {"pid": member.pid, "proven": []})
    scanned, stats = (_keyscan_member(runs, member.pid, diff.rows["candidates"], budget_s)
                      if want_keyscan else (None, None))
    return _member_report(member, swept, scanned, stats)


def _redact(members: Sequence[Dict[str, Any]], include_keys: bool) -> None:
    for member in members:
        for row in member["proven"]:
            key = row.pop("_key")
            row.pop("key_hex", None)
            if include_keys:
                row["key_hex"] = key.hex()


@dataclass
class _Run:
    """Everything one discovery needs once the inputs are resolved."""

    diff: Differential
    choice: OracleChoice
    plan: Optional[co.SweepPlan]
    sources: Tuple[str, ...]
    budget_s: Optional[float]


def _resolve(diff: Differential, sources: Tuple[str, ...], oracle: Dict[str, Any],
             sweep: Dict[str, Any]) -> _Run:
    kind, params = oracle["kind"], dict(oracle["params"] or {})
    if kind:
        choice = _explicit_oracle(kind, params, oracle["sample_path"], oracle["residue"])
    else:
        choice = _suggested_oracle(diff.members[0].path, oracle["image_sample"],
                                   oracle["work_dir"], oracle["residue"])
    plan = (co.make_plan(chains=choice.chains, residue=choice.residue is not None,
                         residue_params=choice.residue, include_keys=True, **sweep)
            if SOURCE_DIFFERENTIAL in sources else None)
    choice.info.update(chains=[c.label for c in choice.chains + _residue_chains(choice)])
    return _Run(diff, choice, plan, sources, _budget(sweep["budget_s"]))


def _budget(budget_s: Optional[float]) -> Optional[float]:
    """Seconds per member; None / <= 0 / inf = unlimited (``make_plan``'s rule)."""
    return None if budget_s is None or budget_s <= 0 or budget_s == float("inf") else float(budget_s)


def _execute(run: _Run, on_progress: Progress,
             is_cancelled: Optional[Callable[[], bool]]) -> List[Dict[str, Any]]:
    members, total = [], len(run.diff.members)
    for index, member in enumerate(run.diff.members):
        _check_cancel(is_cancelled)
        _report(on_progress, 0.1 + 0.8 * index / max(total, 1),
                f"member {index + 1}/{total} (pid {member.pid})")
        members.append(_sweep_one(member, run.diff, run.plan,
                                  SOURCE_KEYSCAN in run.sources, run.budget_s))
    return members


def _differential_agreement(members: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """J2's slot agreement (rows annotated in place) over the differential's proofs."""
    return co.slot_agreement([{"pid": m["pid"], "proven": [
        r for r in m["proven"] if SOURCE_DIFFERENTIAL in r["sources"]]} for m in members])


def _discover_differential(image_path: Optional[str], dump_paths: Optional[Sequence[str]],
                           selector: Dict[str, Any], diff_options: Dict[str, Any]
                           ) -> Differential:
    if bool(image_path) == bool(dump_paths):
        raise _invalid("give exactly one of image_path (+ a group selector) or dump_paths",
                       "discover.input_form")
    if image_path:
        return _image_differential(image_path, selector, diff_options)
    if len(dump_paths or ()) < 2:
        raise _invalid("a differential needs >= 2 dumps", "discover.too_few_dumps")
    return _dumps_differential(list(dump_paths or ()), diff_options["align_by"],
                               diff_options["propagate"], diff_options["top"])


def _auto_image_sample(image_sample: Optional[bool], diff: Differential) -> bool:
    """Recover a page-cache vault only for a vault daemon's group (it costs three vol runs)."""
    if image_sample is not None:
        return image_sample
    return diff.image is not None and any(m.comm in VAULT_DAEMONS for m in diff.members)


def discover_keys_result(
    *,
    image_path: Optional[str] = None,
    isf: Optional[str] = None,
    comm: Optional[str] = None,
    pids: Optional[List[int]] = None,
    group: Optional[int] = None,
    include_parent: bool = False,
    dump_paths: Optional[Sequence[str]] = None,
    top: int = DEFAULT_TOP,
    align_by: str = "auto",
    propagate: bool = True,
    case_dir: Optional[str] = None,
    sources: Sequence[str] = SOURCES,
    oracle_kind: str = "",
    oracle_params: Optional[Mapping[str, Any]] = None,
    oracle_sample_path: Optional[str] = None,
    image_sample: Optional[bool] = None,
    residue: Optional[bool] = None,
    unaligned: bool = False,
    lengths: Optional[Sequence[int]] = None,
    budget_s: Optional[float] = co.DEFAULT_BUDGET_S,
    max_regions: Optional[int] = None,
    include_keys: bool = False,
    synthesize: bool = False,
    synth_name: str = "memdiver_discovered",
    hold_out: Optional[int] = None,
    synth_options: Optional[Mapping[str, Any]] = None,
    on_progress: Progress = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> ServiceResult:
    """Blind run: differential -> memory-only oracle -> proven keys -> (optional) plugin.

    Input: *image_path* + a group selector (*comm* / *pids* / *group*, as
    ``sibling_diff_result``; *isf*, *include_parent*, *case_dir*, *align_by*, *propagate*
    too), or *dump_paths* (>= 2 ``.msl`` / ``.mdview``; member ``pid`` = dump index,
    ``process_pid`` from a process view). *sources*: ``differential`` / ``keyscan``.
    Oracle: *oracle_kind* + *oracle_params* (+ *oracle_sample_path*), else the suggestion;
    *image_sample* None = recover a vault sample only for a vault daemon's group; *residue*
    None = as suggested. Sweep: *unaligned*, *lengths*, *budget_s* (seconds per member, also
    keyscan's; None / <= 0 = unlimited), *max_regions*. *include_keys* adds ``key_hex``.
    *synthesize*: plugin *synth_name* from the proven keys of every member but the held-out
    one (*hold_out*: a member pid, default the last member); *synth_options* go to
    ``synthesize_vol3_plugin`` (``case_dir``, ``vol_bin``, ``symbol_dirs``, ``verify_on``,
    ...). *on_progress(fraction, message)* / *is_cancelled()* for a job (``Cancelled``).
    """
    chosen = _checked_sources(sources)
    started = time.perf_counter()
    _report(on_progress, 0.0, "differential")
    diff = _discover_differential(
        image_path, dump_paths,
        {"isf": isf, "comm": comm, "pids": pids, "group": group,
         "include_parent": include_parent},
        {"top": top, "align_by": align_by, "propagate": propagate, "case_dir": case_dir})
    _check_cancel(is_cancelled)
    run = _resolve(diff, chosen, {
        "kind": oracle_kind, "params": oracle_params, "sample_path": oracle_sample_path,
        "residue": residue, "image_sample": _auto_image_sample(image_sample, diff),
        "work_dir": case_dir},
        {"lengths": lengths, "unaligned": unaligned, "budget_s": budget_s,
         "max_regions": max_regions})
    members = _execute(run, on_progress, is_cancelled)
    agreement = _differential_agreement(members)
    slots = key_slots(members)
    verdict, why = group_verdict(members)
    synthesis = None
    if synthesize:
        _check_cancel(is_cancelled)
        _report(on_progress, 0.9, "synthesis")
        synthesis = _synthesize(members, slots, run.choice, synth_name, hold_out,
                                dict(synth_options or {}, is_cancelled=is_cancelled))
    _redact(members, include_keys)
    _report(on_progress, 1.0, "done")
    return ServiceResult.ok({
        "differential": diff.info, "sources": list(chosen), "oracle": run.choice.info,
        "plan": run.plan.to_dict() if run.plan else None, "members": members,
        "slot_agreement": agreement, "key_slots": slots, "verdict": verdict, "verdict_reason": why,
        "synthesis": synthesis, "seconds": round(time.perf_counter() - started, 3)})


__all__ = ["DEFAULT_TOP", "SOURCES", "discover_keys_result", "group_verdict", "key_slots",
           "synthesis_entries"]
