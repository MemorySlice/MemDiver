"""Rank memory differences and verify candidate keys within each capture.

Discovery uses a group of process views or two or more dumps.
The differential ranks regions and maps them to each member's
virtual addresses. The candidate sources are windows from those
regions and the structure checks from keyscan. Both are enabled
by default. The oracle checks candidates against evidence from
the same member.

The report gives each proof's address, length, source, oracle,
and region rank when available: one row per address and key
bytes in a member, however many overlapping regions or sources
proved it (``sources``; ``regions`` lists the region windows).
Group slots use region rank, offset, length, and key kind, one
per region window that proved the row. Low-entropy proofs alone do not
produce a recovered verdict. Search limits and missing memory
can lead to an inconclusive result. The budget is one wall-clock
deadline per member that both sources share; keyscan runs first and
stops at its share, so the differential sweep is never starved.

Pointer propagation is on by default. Dumps that cannot propagate,
such as native ``.msl`` slices (aligned by module and offset), are
compared without it, with a coded warning, never refused.

Optional plugin synthesis reserves one member for verification.
It needs at least two other members with verified keys. It first
tries rank slots covered by every learner. If these yield no
entry, it tries shared pointer paths. For supported Windows
captures, the pointer-path stages try heap-bounded module roots
and static-data anchors before using window-based paths.
Some recipe refusals also allow one attempt with different
pointer-paired keys. See :mod:`memdiver.app.discover_pairing`.

By default, rows omit the full key bytes. They still include a
key identifier and a fingerprint with a short byte prefix.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import (Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set,
                    Tuple)

from memdiver.app.discover_pairing import PAIRING_POINTER_PATH, PAIRING_RANK
from memdiver.app.tools_sibling_diff import PROPAGATION_SKIPPED
from memdiver.engine.progress import raise_if_cancelled
from memdiver.core.service_errors import invalid_input, CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult
from memdiver.engine import candidate_oracle as co

SOURCE_DIFFERENTIAL, SOURCE_KEYSCAN = "differential", "keyscan"
SOURCES: Tuple[str, ...] = (SOURCE_DIFFERENTIAL, SOURCE_KEYSCAN)
VERDICT_RECOVERED, VERDICT_NONE, VERDICT_INCONCLUSIVE = "recovered", "none_proven", "inconclusive"
#: Ranked candidate regions taken from the differential (the sweep budget bounds the work).
DEFAULT_TOP = 1000
MIN_LEARNERS = 2
#: keyscan's share of a member's budget when the differential sweep runs after it: the sweep
#: keeps the whole deadline, so it gets at least the rest plus whatever keyscan leaves unused.
KEYSCAN_BUDGET_SHARE = 0.5
KIND_ENC, KIND_MAC, KIND_KEY = co.KIND_ENC, co.KIND_MAC, co.KIND_KEY
#: The vault daemons whose page-cache sample ``suggest_format_oracle`` can recover.
VAULT_DAEMONS = frozenset({"gocryptfs"})
_KEYSCAN_ORACLE = {"aes": ("derived-state", {"chain": "aes"}),
                   "chacha20": ("derived-state", {"chain": "chacha20-keystream"}),
                   # app/discover_chachapoly: two OpenSSH chacha_ctx halves, proven by residue
                   "chacha20-poly1305": (co.PACKET_RESIDUE, co.DEFAULT_RESIDUE_PARAMS)}

Progress = Optional[Callable[[float, str], None]]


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
    #: Coded warnings (``{"code", "severity", "message", "details"}``) for the payload.
    warnings: List[Dict[str, Any]] = field(default_factory=list)


def _checked_sources(sources: Sequence[str]) -> Tuple[str, ...]:
    chosen = tuple(dict.fromkeys(str(s) for s in sources))
    unknown = [s for s in chosen if s not in SOURCES]
    if not chosen or unknown:
        raise invalid_input(f"sources must be a non-empty subset of {list(SOURCES)}; got "
                       f"{list(sources)}", "discover.invalid_sources")
    return chosen


def _image_differential(image_path: str, selector: Dict[str, Any],
                        options: Dict[str, Any]) -> Differential:
    from memdiver.app.tools_sibling_diff import sibling_diff_result
    payload = sibling_diff_result(image_path, **selector, **options).payload
    members = [Member(int(m["pid"]), str(m["view_path"]), m.get("comm"), int(m["pid"]))
               for m in payload["members"]]
    return Differential(_sweep_input(payload["candidates"], members),
                        members, _diff_info(payload, "image"), payload["image"],
                        warnings=list(payload.get("warnings") or ()))


def _dumps_differential(dump_paths: Sequence[str], align_by: str, propagate: bool,
                        top: int) -> Differential:
    """The sibling-diff ranking and member VAs over N dumps (member id = dump index).

    Propagation is on by default, but the dumps may not support it (a native ``.msl``
    aligns by module + offset): such a run proceeds WITHOUT it and says so in a
    :data:`PROPAGATION_SKIPPED` warning rather than refusing valid dumps
    (:func:`memdiver.app.tools_sibling_diff._rank_members`).
    """
    from memdiver.app.tools_sibling_diff import _rank_members
    from memdiver.core.image import sibling_diff as rules
    rules.validate_align_by(align_by)
    started = time.perf_counter()
    ids = list(range(len(dump_paths)))
    analysis = _rank_members(dump_paths, ids, align_by, "all", propagate, top)
    members = [Member(i, str(p), None, _view_pid(p)) for i, p in zip(ids, dump_paths)]
    info = {"mode": "dumps", "alignment": analysis["alignment"], "propagate": propagate,
            "propagate_effective": analysis["propagate_effective"],
            "num_candidates": analysis["num_candidates"],
            "seconds": round(time.perf_counter() - started, 3)}
    return Differential(_sweep_input(analysis["candidates"], members), members, info,
                        warnings=analysis["warnings"])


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
    """The differential payload's reported fields (``propagate`` / ``propagate_effective``
    as every differential states them; its ``warnings`` go to :class:`Differential`)."""
    keep = ("image", "capture_id", "isf", "selector", "group", "regime", "frames",
            "propagate", "propagate_effective", "alignment", "num_candidates",
            "taxonomy_counts", "timings")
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
            raise invalid_input(str(exc), "discover.bad_oracle_sample") from None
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
                    candidates: Sequence[Mapping[str, Any]], run: "_Run",
                    deadline: Optional[float]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """keyscan's proven keys until the member's *deadline* (``time.monotonic()``; None =
    unlimited); with ``run.chachapoly`` also its unverified OpenSSH ChaCha halves paired and
    proven by packet residue (``summary["chachapoly"]``, only when a pair exists)."""
    hits, stats = _keyscan(runs, deadline)
    live = [h for h in hits if h["proof"] == "proven" and not h["test_vector"]]
    summary = {k: stats.get(k) for k in ("bytes_scanned", "bytes_total", "seconds",
                                         "complete", "stopped", "keys", "skipped")}
    rows = [_keyscan_row(h, pid, candidates) for h in live]
    if run.chachapoly:
        rows += _chachapoly_rows(runs, hits, pid, candidates, deadline, summary)
    return rows, summary


def _chachapoly_rows(runs: Sequence[Tuple[int, bytes]], hits: Sequence[Mapping[str, Any]],
                     pid: int, candidates: Sequence[Mapping[str, Any]],
                     deadline: Optional[float], summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The 64-byte keys of keyscan's OpenSSH ``chacha_ctx`` half pairs that packet residue
    proves (:mod:`memdiver.app.discover_chachapoly`); the report joins *summary*."""
    from memdiver.app import discover_chachapoly as cp
    pairs = cp.half_pairs(hits)
    if not pairs:
        return []
    proven, summary["chachapoly"] = cp.prove_pairs(runs, pairs, deadline)
    return [_chachapoly_row(runs, pair, verdict, pid, candidates) for pair, verdict in proven]


def _chachapoly_row(runs: Sequence[Tuple[int, bytes]], pair: Any, verdict: Any, pid: int,
                    candidates: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """A proven pair as a keyscan row at the key's first contiguous copy (else its main half)."""
    from memdiver.app.discover_chachapoly import ALGORITHM, OPENSSH_CHACHA_LAYOUT
    from memdiver.engine.oracle_memory import find_in_runs
    hit = {"va": next(iter(find_in_runs(runs, pair.key, 1)), pair.main_va), "key": pair.key,
           "algorithm": ALGORITHM, "encoding": "natural", "proof": "proven",
           "detail": "%s halves at %#x / %#x; %s" % (OPENSSH_CHACHA_LAYOUT, pair.main_va,
                                                    pair.header_va, verdict.verdict.detail)}
    return dict(_keyscan_row(hit, pid, candidates), outcome=verdict.outcome)


# --------------------------------------------------------------------------- per member


def _key_kind(row: Mapping[str, Any]) -> str:
    """enc / mac / key from the proving chain (residue: its own role); the sweep's rule."""
    return co.proof_kind(row)


def _merge_keyscan(proven: List[Dict[str, Any]], scanned: Sequence[Dict[str, Any]]) -> None:
    """Add keyscan rows; one at the VA of an existing proof with the same bytes joins it."""
    at: Dict[Tuple[int, bytes], Dict[str, Any]] = {}
    for p in proven:
        at.setdefault((p["va"], p["_key"]), p)
    for row in scanned:
        same = at.get((row["va"], row["_key"]))
        if same is not None:
            same["sources"].append(SOURCE_KEYSCAN)
            same.setdefault("keyscan_detail", row["detail"])
            same.setdefault("fingerprint_natural", row["fingerprint_natural"])
        else:
            proven.append(dict(row, sources=[SOURCE_KEYSCAN]))


def _annotate(proven: List[Dict[str, Any]]) -> None:
    """Add the key kind, fingerprint, and schedule relationship to each proof.

    If the natural-order fingerprint differs from the stored-order
    fingerprint, report both. Mark a longer proof as a schedule of
    the shortest proven prefix at the same address.
    """
    from memdiver.vol3plugins.memdiver.keyscan import fingerprint
    by_va: Dict[int, List[Dict[str, Any]]] = {}
    for row in proven:
        by_va.setdefault(row["va"], []).append(row)
    for row in proven:
        row["key_kind"] = _key_kind(row)
        stored = fingerprint(row["_key"])
        row["fingerprint"] = row.pop("fingerprint_natural", None) or stored
        if row["fingerprint"] != stored:
            row["fingerprint_stored"] = stored
        shorter = [p for p in by_va[row["va"]] if p["length"] < row["length"]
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
    """Return proven rows except schedules that begin with a shorter proven key at the same address."""
    return [row for row in member.get("proven", ()) if row.get("schedule_of") is None]


# --------------------------------------------------------------------------- group


def _slots(row: Mapping[str, Any]) -> List[Tuple[int, int, int, str]]:
    """The row's ``(rank, offset, length, key kind)`` slots: one per candidate-region window
    that proved its bytes at its address (:func:`co.proof_sites`), first one first."""
    slots = [(int(site["rank"]), int(site["offset"]), int(row["length"]), str(row["key_kind"]))
             for site in co.proof_sites(row)]
    return list(dict.fromkeys(slots))


def key_slots(members: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Proven keys grouped across members by ``(rank, offset, length, key kind)``."""
    slots: Dict[Tuple[int, int, int, str], Dict[int, Dict[str, Any]]] = {}
    for member in members:
        for row in _keys_of(member):
            for slot in _slots(row):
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
    """Return the discovery verdict and its reason.

    Report recovery if any proof qualifies after the low-entropy check.
    Otherwise, report an inconclusive result for missing memory, an
    exhausted budget, an incomplete scan, or zero tested windows.
    Report ``none_proven`` when the completed checks yielded no proof.
    """
    if any(not row["low_entropy"] for m in members for row in _keys_of(m)):
        return VERDICT_RECOVERED, "a key was proven by an oracle from memory alone"
    short = [str(m["pid"]) for m in members if m.get("budget_exhausted")
             or isinstance(m.get("skipped"), str)   # "no memory" (a count dict otherwise)
             or (m.get("keyscan") or {}).get("complete") is False
             or ((m.get("keyscan") or {}).get("chachapoly") or {}).get("budget_exhausted")]
    if short:
        return VERDICT_INCONCLUSIVE, ("nothing proven, and the budget ran out or memory was "
                                      "missing for member(s) %s" % ", ".join(short))
    if members and not any(_windows_tested(m) for m in members):
        usable = ", ".join("%s: %s" % (m["pid"], m.get("regions_usable", "?")) for m in members)
        return VERDICT_INCONCLUSIVE, ("nothing proven, and no candidate window was tested in "
                                      "any member (regions usable per member: %s)" % usable)
    return VERDICT_NONE, "every window was verified and none was proven"


def _proven_by(members: Sequence[Mapping[str, Any]]) -> List[str]:
    """The oracles that proved the members' keys, first proof first: each key row's chain,
    with ``+<kind>`` when the oracle that proved it is another kind (a keyscan
    ``chacha20-poly1305`` pair proven by packet residue). Empty when nothing was proven;
    ``oracle.chains`` stays the configured chains."""
    labels: Dict[str, None] = {}
    for member in members:
        for row in _keys_of(member):
            labels[_proof_label(row)] = None
    return list(labels)


def _proof_label(row: Mapping[str, Any]) -> str:
    chain = str(row.get("chain") or "?")
    kind = (row.get("oracle") or {}).get("kind")
    if chain.startswith("ks:") and kind == co.PACKET_RESIDUE:
        return "%s+%s" % (chain, kind)
    return chain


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
    """Select the member to reserve for verification.

    Default to the last member. Match an explicit value to the
    member identifier first, then to a unique captured process PID.
    """
    if hold_out is None:
        return members[-1]
    by_id = next((m for m in members if m["pid"] == hold_out), None)
    if by_id is not None:
        return by_id
    by_pid = [m for m in members if _member_process_pid(m) == hold_out]
    if len(by_pid) == 1:
        return by_pid[0]
    ids = [m["pid"] for m in members]
    why = "matches several members' process pid" if by_pid else "is not a member"
    raise invalid_input(f"hold_out {hold_out} {why}; pass a member id {ids} (the dump index "
                   f"over N dumps, the process pid over an image)", "discover.invalid_hold_out")


def _member_process_pid(member: Mapping[str, Any]) -> Optional[int]:
    """The member's process pid: its ``.mdview`` view's, else its ``.msl`` header's."""
    if member.get("process_pid") is not None:
        return int(member["process_pid"])
    return _msl_header_pid(member.get("path"))


def _msl_header_pid(path: Any) -> Optional[int]:
    """The pid in a ``.msl`` file header (unencrypted; 0 = none recorded), else None."""
    if not path or Path(path).suffix != ".msl":
        return None
    from memdiver.msl.reader import MslReader
    try:
        with MslReader(Path(path)) as reader:  # no key given: the header is read, not decrypted
            pid = reader.file_header.pid
    except (OSError, ValueError):
        return None
    return int(pid) or None


def _entry_oracle(row: Mapping[str, Any], choice: OracleChoice) -> Dict[str, Any]:
    if row["chain"].startswith("ks:"):
        kind, params = _KEYSCAN_ORACLE[row["chain"][3:]]
        return {"kind": kind, "params": dict(params)}
    chain = next(c for c in choice.chains + _residue_chains(choice) if c.label == row["chain"])
    spec: Dict[str, Any] = {"kind": chain.kind, "params": dict(chain.params)}
    if chain.label in choice.sample_paths:
        spec["sample_path"] = choice.sample_paths[chain.label]
    return spec


def _row_oracle(row: Mapping[str, Any], choice: OracleChoice) -> Optional[Dict[str, Any]]:
    """:func:`_entry_oracle` of a proven row, ``None`` for a chain the choice does not hold."""
    try:
        return _entry_oracle(row, choice)
    except (KeyError, StopIteration):
        return None


def _wire_labels_and_oracles(members: Sequence[Dict[str, Any]], slots: Sequence[Dict[str, Any]],
                             choice: OracleChoice) -> None:
    """Add the oracle specification to each proof and label each slot by kind and order."""
    for member in members:
        for row in member["proven"]:
            row["oracle"] = _row_oracle(row, choice)
    first: Dict[Tuple[int, int, int, str], Mapping[str, Any]] = {}
    for member in members:
        for slot_key, row in _first_row_by_slot(member).items():
            first.setdefault(slot_key, row)
    label = _Labeller()
    for slot in slots:
        slot["label"] = label(slot["key_kind"])
        row = first.get(_slot_of(slot))
        slot["oracle"] = None if row is None else row["oracle"]


def _residue_chains(choice: OracleChoice) -> List[co.Chain]:
    return [co.residue_chain(choice.residue)] if choice.residue is not None else []


class _Labeller:
    """Role labels in order per key kind: ``enc_1``, ``mac_1``, ``enc_2`` ... (no structure or
    residue mode here names a direction)."""

    def __init__(self) -> None:
        self._counts: Dict[str, int] = {}

    def __call__(self, kind: str) -> str:
        self._counts[kind] = self._counts.get(kind, 0) + 1
        return "%s_%d" % (kind, self._counts[kind])


def synthesis_entries(learners: Sequence[Mapping[str, Any]], slots: Sequence[Dict[str, Any]],
                      choice: OracleChoice) -> Tuple[List[Dict[str, Any]], List[str]]:
    """One labelled entry per slot proven in EVERY learner (low-entropy slots left out)."""
    entries, left_out, label = [], [], _Labeller()
    pids = {int(m["pid"]) for m in learners}
    first = [_first_row_by_slot(m) for m in learners]
    for slot in slots:
        if not pids <= set(slot["pids"]) or slot["low_entropy"]:
            left_out.append(slot["slot"])
            continue
        rows = [by_slot[_slot_of(slot)] for by_slot in first]
        entries.append({"label": label(slot["key_kind"]), "slot": slot["slot"],
                        "_keys": [r["_key"].hex() for r in rows],
                        "oracle": _entry_oracle(rows[0], choice)})
    return entries, left_out


def _slot_of(slot: Mapping[str, Any]) -> Tuple[int, int, int, str]:
    return slot["rank"], slot["offset"], slot["length"], slot["key_kind"]


def _first_row_by_slot(member: Mapping[str, Any]
                       ) -> Dict[Tuple[int, int, int, str], Mapping[str, Any]]:
    """The member's first key row in each slot (one pass: a member may hold many proofs)."""
    first: Dict[Tuple[int, int, int, str], Mapping[str, Any]] = {}
    for row in _keys_of(member):
        for slot in _slots(row):
            first.setdefault(slot, row)
    return first


def _synth_call(entries: Sequence[Dict[str, Any]], learners: Sequence[Mapping[str, Any]],
                held_out: Mapping[str, Any], name: str, options: Mapping[str, Any],
                labelled: bool = False) -> Any:
    """``synthesize_vol3_plugin`` for *entries*: one entry as a single key unless *labelled*
    (a heap-bounded pairing's entries always go as labelled keys, so the recipe runs the
    Windows precedence per label)."""
    from memdiver.app import vol3_synth
    kwargs: Dict[str, Any] = dict(options, dump_paths=[m["path"] for m in learners],
                                  name=name, locator=vol3_synth.LOCATOR_AUTO)
    if held_out.get("process_pid") is not None:
        if kwargs.get("full_image"):   # sliced image members: verify the held-out pid there only
            kwargs.setdefault("pid", held_out["process_pid"])
        else:
            kwargs["prove_pids"] = [held_out["process_pid"]]
    elif held_out.get("path"):  # N dumps: run the plugin on the held-out dump itself
        kwargs["prove_paths"] = [held_out["path"]]
    if len(entries) == 1 and not labelled:
        oracle = entries[0]["oracle"]
        kwargs.update(key_hex=list(entries[0]["_keys"]), key_label=entries[0]["label"],
                      oracle_kind=oracle["kind"], oracle_params=oracle["params"])
        if oracle.get("sample_path"):
            kwargs["oracle_sample_path"] = oracle["sample_path"]
    else:
        kwargs["keys"] = [{"label": e["label"], "key_hex": list(e["_keys"]),
                           "oracles": [e["oracle"]]} for e in entries]
    return vol3_synth.synthesize_vol3_plugin(**kwargs)


def _image_synth_options(diff: Differential,
                         synth_options: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """*synth_options*, plus ``full_image`` = the differential's image when its members are
    slices extracted from it (Windows ``.msl``), not ``.mdview`` views: the held-out pid is
    then proven in that image (``_synth_call`` passes it as the image's ``pid``), which
    slices alone cannot name."""
    options = dict(synth_options or {})
    sliced = diff.image is not None and not all(
        str(m.path).endswith(".mdview") for m in diff.members)
    if sliced and not options.get("full_image"):
        options["full_image"] = str(diff.image)
    return options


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
    run = _SynthRun(learners, held, name, options, left_out)
    if entries:
        try:
            return run.done(entries, PAIRING_RANK)
        except CapabilityError as exc:
            return _after_rank_refusal(run, choice, entries, exc)
    # rank pairing names no slot: pair by shared pointer paths instead
    pointer = _pointer_path_entries(learners, choice, options.get("is_cancelled"))
    if not pointer.entries:
        return _no_slot_refusal(held, learners, left_out, pointer.summary)
    return run.done(pointer.entries, PAIRING_POINTER_PATH, labelled=pointer.labelled,
                    pointer_path=pointer.summary)


#: The recipe builder's refusals of a rank-paired synthesis (no locator reaches the slot's
#: keys alike in every learner) after which the pointer-path pairing is tried.
RANK_RECIPE_REFUSALS = frozenset({"synth.vol3_plugin.recipe",
                                  "synth.vol3_plugin.degenerate_anchor",
                                  "synth.vol3_plugin.high_entropy_context"})


@dataclass
class _SynthRun:
    """One synthesis' fixed inputs; :meth:`done` synthesizes *entries* and reports them."""

    learners: Sequence[Mapping[str, Any]]
    held: Mapping[str, Any]
    name: str
    options: Mapping[str, Any]
    left_out: List[str]

    def done(self, entries: Sequence[Dict[str, Any]], pairing: str, labelled: bool = False,
             **extra: Any) -> Dict[str, Any]:
        result = _synth_call(entries, self.learners, self.held, self.name, self.options,
                             labelled)
        path = _plugin_path(result)
        return {"status": "done", "held_out": self.held["pid"],
                **({"plugin_path": path} if path else {}),
                "learners": [m["pid"] for m in self.learners], "left_out": self.left_out,
                "labels": [{"label": e["label"], "slot": e["slot"], "oracle": e["oracle"]}
                           for e in entries],
                "result": {k: v for k, v in dict(result).items() if k != "source"},
                "pairing": pairing, **extra}


def _plugin_path(result: Mapping[str, Any]) -> Optional[str]:
    """The emitted plugin ``.py``: in the case when stored, else in the kept temp dir."""
    stored = result.get("stored") or {}
    if stored.get("path"):
        return str(stored["path"])
    return next((str(p) for p in result.get("export_files") or () if str(p).endswith(".py")),
                None)


def _after_rank_refusal(run: _SynthRun, choice: OracleChoice,
                        rank_entries: Sequence[Dict[str, Any]],
                        exc: CapabilityError) -> Dict[str, Any]:
    """Retry selected recipe errors with pointer-paired keys.

    Use the original error when there is no alternative pairing or
    when the retry raises a capability error.
    """
    if exc.code not in RANK_RECIPE_REFUSALS:
        raise exc
    pointer = _pointer_path_entries(run.learners, choice, run.options.get("is_cancelled"))
    entries = pointer.entries
    same = {tuple(e["_keys"]) for e in entries} <= {tuple(e["_keys"]) for e in rank_entries}
    if not entries or same:
        raise exc
    try:
        return run.done(entries, PAIRING_POINTER_PATH, labelled=pointer.labelled,
                        pointer_path=pointer.summary,
                        rank_refused={"code": exc.code, "reason": str(exc),
                                      "slots": [e["slot"] for e in rank_entries]})
    except CapabilityError:
        raise exc from None


@dataclass
class _PointerEntries:
    """The pointer-path pairing's synthesis entries, its summary, and whether they must
    synthesize as labelled keys (a heap-bounded or thread-rooted pairing)."""

    entries: List[Dict[str, Any]]
    summary: Dict[str, Any]
    labelled: bool


def _pointer_path_entries(learners: Sequence[Mapping[str, Any]], choice: OracleChoice,
                         is_cancelled: Optional[Callable[[], bool]] = None) -> _PointerEntries:
    """Build labelled synthesis entries from the ranked pointer slots and include their pairing summary."""
    pairing, bounded = _pointer_pairing(learners, is_cancelled)
    label = _Labeller()
    entries = [{"label": label(slot.kind), "slot": slot.name,
                "_keys": [key.hex() for key in slot.keys],
                "oracle": _entry_oracle(slot.nodes[0].row, choice)} for slot in pairing.slots]
    return _PointerEntries(entries, pairing.summary(), bounded)


class _PointerStage(NamedTuple):
    """One stage of the pointer-path precedence."""

    key: str                       # where a slot-less stage's summary goes in the result
    label: str                     # its name in a refusal's reasons
    pairing: str                   # its ``discover_pairing`` function
    labelled: bool                 # its slots synthesize as labelled keys
    opener: Optional[str] = None   # the ``LearnerPool`` opener it reads the learners by


#: The precedence ``vol3 synthesize`` learns each label by (heap-bounded, window
#: module-rooted, value-rooted, thread-rooted: its ``with_window_thread_fallback``).
POINTER_STAGES = (
    _PointerStage("heap_bounded", "heap-bounded", "windows_bounded_pairing", True),
    _PointerStage("module_window", "module-rooted", "pointer_pairing", False, "member"),
    _PointerStage("value", "value-rooted", "value_pairing", True, "member"),
    _PointerStage("thread", "thread-rooted", "thread_pairing", True, "thread_member"))
#: The stage whose result leads when no stage pairs: its summary is the pairing's top level.
FALLBACK_STAGE = "module_window"


def _pointer_pairing(learners: Sequence[Mapping[str, Any]],
                     is_cancelled: Optional[Callable[[], bool]]) -> Tuple[Any, bool]:
    """Pair by the precedence ``vol3 synthesize`` learns each label by: Windows heap-bounded
    paths, then window module-rooted paths, then value-rooted (static-data tag) paths, then
    thread-rooted paths (its ``with_window_thread_fallback``). Like the synthesizer's per-label precedence, each
    later stage pairs only the keys no earlier stage paired, so one key can be reached by a
    static anchor and the other by a thread stack.

    Return the pairing (the first stage with slots, later stages' slots appended; without
    any, the window pairing) and whether it must synthesize as labelled keys (any slot not
    from the window stage). A stage that ran without slots leaves its summary on the result
    (``heap_bounded`` / ``module_window`` / ``value`` / ``thread``).
    """
    from memdiver.app import discover_pairing as dp
    from memdiver.engine.pointer_paths import ROOT_MODULE_WINDOW
    paired: Set[str] = set()

    def rows_of(member: Mapping[str, Any]) -> List[Dict[str, Any]]:
        return [r for r in _keys_of(member) if r["key_id"] not in paired]
    result, labelled, failed = None, False, {}
    with dp.LearnerPool() as pool:
        for stage in POINTER_STAGES:
            if result is not None and not all(rows_of(m) for m in learners):
                break
            opener = getattr(pool, stage.opener) if stage.opener else None
            pairing = getattr(dp, stage.pairing)(learners, rows_of, opener=opener,
                                                 is_cancelled=is_cancelled)
            if pairing is None:      # heap-bounded: some learner has no parsed Windows heap
                continue
            if not pairing.slots:
                failed[stage.key] = pairing
                continue
            paired.update(n.row["key_id"] for s in pairing.slots for n in s.nodes + s.peers)
            if result is None:
                result, labelled = pairing, stage.labelled
                if stage.key == FALLBACK_STAGE and "heap_bounded" in failed:
                    result.info["root_kind"] = ROOT_MODULE_WINDOW
            else:
                _append_stage(result, stage.key, pairing)
                labelled = True
    if result is None:
        result = failed.pop(FALLBACK_STAGE)
    for name, pairing in failed.items():
        result.info[name] = pairing.summary()
    return result, labelled


def _append_stage(result: Any, name: str, pairing: Any) -> None:
    """Add a later precedence stage's slots (and its summary under *name*) to *result*."""
    result.slots.extend(pairing.slots)
    result.refused.extend(pairing.refused)
    result.info[name] = pairing.summary()


def _no_slot_refusal(held: Mapping[str, Any], learners: Sequence[Mapping[str, Any]],
                     left_out: List[str], pointer: Mapping[str, Any]) -> Dict[str, Any]:
    """No rank slot and no pointer-path slot: ``no_common_key`` (rank's refusal, with the
    pointer-path summary and every pointer stage's reason), or the pointer pairing's named
    ambiguity when it refused one."""
    from memdiver.app.discover_pairing import AMBIGUOUS
    code, reason = "discover.no_common_key", "no key slot is proven in every learner"
    stages = _pointer_path_reasons(pointer)
    if pointer.get("refused"):
        code, reason = AMBIGUOUS, "%s; pointer-path pairing: %s" % (
            reason, pointer["refused"][0]["reason"])
    elif stages:
        reason = "%s; %s" % (reason, stages)
    return _refusal(code, reason, held_out=held["pid"], learners=[m["pid"] for m in learners],
                    left_out=left_out, pointer_path=dict(pointer))


def _pointer_path_reasons(pointer: Mapping[str, Any]) -> str:
    """Why each pointer-path stage found no slot, in precedence order (heap-bounded,
    window module-rooted, value-rooted, thread-rooted), as one line for a refusal."""
    parts = []
    for stage in POINTER_STAGES:
        info = pointer if stage.key == FALLBACK_STAGE else pointer.get(stage.key)
        if isinstance(info, Mapping) and info.get("reason"):
            parts.append("%s: %s" % (stage.label, info["reason"]))
    return "; ".join(parts)


# --------------------------------------------------------------------------- entry point


def _report(on_progress: Progress, fraction: float, message: str) -> None:
    if on_progress is not None:
        on_progress(max(0.0, min(1.0, fraction)), message)


def _keyscan_deadline(started: float, run: "_Run") -> Optional[float]:
    """keyscan's deadline: the member's whole budget, or its share of it when the
    differential sweep runs after it (None = unbounded)."""
    if run.budget_s is None:
        return None
    sweeps = run.plan is not None     # the plan exists only with the differential source
    return started + run.budget_s * (KEYSCAN_BUDGET_SHARE if sweeps else 1.0)


def _sweep_one(member: Member, run: "_Run") -> Dict[str, Any]:
    """Both sources over one member, within ONE deadline (``run.budget_s`` from the start).

    keyscan goes first: one bounded linear scan, so the open-ended differential chains
    cannot starve it; the differential sweep gets what is left of the same budget. When
    both run, keyscan stops at its share (:data:`KEYSCAN_BUDGET_SHARE`) so it cannot starve
    the sweep either.
    """
    started = time.monotonic()
    deadline = None if run.budget_s is None else started + run.budget_s
    runs = _member_runs(member.path)
    candidates = run.diff.rows["candidates"]
    scanned, stats = (_keyscan_member(runs, member.pid, candidates, run,
                                      _keyscan_deadline(started, run))
                      if SOURCE_KEYSCAN in run.sources else (None, None))
    one = {"candidates": candidates, "members": [{"pid": member.pid}]}
    swept = (co.candidate_sweep(one, {member.pid: runs}, run.plan, deadline=deadline)
             ["members"][0] if run.plan else {"pid": member.pid, "proven": []})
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
    #: One wall-clock deadline per member, shared by keyscan and the differential sweep.
    budget_s: Optional[float]
    #: keyscan's OpenSSH ChaCha halves proven by packet residue (off only with residue=False).
    chachapoly: bool = True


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
    return _Run(diff, choice, plan, sources, _budget(sweep["budget_s"]),
                chachapoly=oracle["residue"] is not False)


def _budget(budget_s: Optional[float]) -> Optional[float]:
    """Wall-clock seconds per member (both sources); None / <= 0 / inf = unlimited
    (``make_plan``'s rule)."""
    return None if budget_s is None or budget_s <= 0 or budget_s == float("inf") else float(budget_s)


def _execute(run: _Run, on_progress: Progress,
             is_cancelled: Optional[Callable[[], bool]]) -> List[Dict[str, Any]]:
    members, total = [], len(run.diff.members)
    for index, member in enumerate(run.diff.members):
        raise_if_cancelled(is_cancelled)
        _report(on_progress, 0.1 + 0.8 * index / max(total, 1),
                f"Verifying discovery candidates in capture {index + 1}/{total}: {Path(member.path).name}")
        members.append(_sweep_one(member, run))
    return members


def _differential_agreement(members: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Annotate differential proofs with slot agreement and return the agreement summary."""
    return co.slot_agreement([{"pid": m["pid"], "proven": [
        r for r in m["proven"] if SOURCE_DIFFERENTIAL in r["sources"]]} for m in members])


def _discover_differential(image_path: Optional[str], dump_paths: Optional[Sequence[str]],
                           selector: Dict[str, Any], diff_options: Dict[str, Any]
                           ) -> Differential:
    if bool(image_path) == bool(dump_paths):
        raise invalid_input("give exactly one of image_path (+ a group selector) or dump_paths",
                       "discover.input_form")
    if image_path:
        return _image_differential(image_path, selector, diff_options)
    if len(dump_paths or ()) < 2:
        raise invalid_input("a differential needs >= 2 dumps", "discover.too_few_dumps")
    return _dumps_differential(list(dump_paths or ()), diff_options["align_by"],
                               diff_options["propagate"], diff_options["top"])


def _auto_image_sample(image_sample: Optional[bool], diff: Differential) -> bool:
    """Use the explicit setting or enable image-sample recovery for known vault daemon groups."""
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
    report_synthesis_failure: bool = False,
    on_progress: Progress = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> ServiceResult:
    """Find and verify candidate keys in a group of captures.

    Provide an image and a group selector, or at least two dump paths.
    For dumps, the member identifier is the zero-based dump index.
    Select differential windows, keyscan, or both in ``sources``.
    Set the oracle kind and parameters explicitly or use the
    suggestion for the first member. ``budget_s`` is one wall-clock
    deadline per member, shared by both sources (keyscan first, up to
    its share ``KEYSCAN_BUDGET_SHARE``; the sweep gets the rest).
    Use ``include_keys`` to include key bytes as hex in the report.
    Dumps that cannot propagate (a native ``.msl``) run without it
    and the payload's ``warnings`` say so (``discover.propagation_skipped``).

    Set ``synthesize`` to build a Volatility plugin from the shared
    verified slots. ``hold_out`` selects a member by identifier or by
    a unique process PID. It defaults to the last member. Pass
    additional synthesis settings in ``synth_options``. Set
    ``report_synthesis_failure`` to retain discovery on a coded synthesis refusal.

    Return per-member proofs, agreement, shared slots, and a group
    verdict. If requested, include the synthesis result or the
    reason that there were too few learners or no common slot.
    """
    chosen = _checked_sources(sources)
    started = time.perf_counter()
    _report(on_progress, 0.0, "Aligning captures and ranking differences")
    diff = _discover_differential(
        image_path, dump_paths,
        {"isf": isf, "comm": comm, "pids": pids, "group": group,
         "include_parent": include_parent},
        {"top": top, "align_by": align_by, "propagate": propagate, "case_dir": case_dir,
         "symbol_dirs": list((synth_options or {}).get("symbol_dirs") or ()),
         "threads": synthesize})
    raise_if_cancelled(is_cancelled)
    run = _resolve(diff, chosen, {
        "kind": oracle_kind, "params": oracle_params, "sample_path": oracle_sample_path,
        "residue": residue, "image_sample": _auto_image_sample(image_sample, diff),
        "work_dir": case_dir},
        {"lengths": lengths, "unaligned": unaligned, "budget_s": budget_s,
         "max_regions": max_regions})
    members = _execute(run, on_progress, is_cancelled)
    agreement = _differential_agreement(members)
    slots = key_slots(members)
    _wire_labels_and_oracles(members, slots, run.choice)
    verdict, why = group_verdict(members)
    _report(on_progress, 0.9, f"Discovery result: {verdict.replace('_', ' ')}")
    synthesis = None
    if synthesize:
        raise_if_cancelled(is_cancelled)
        _report(on_progress, 0.9, "Learning plugin locators")
        options = _image_synth_options(diff, synth_options)
        options["is_cancelled"] = is_cancelled
        if on_progress is not None:
            options["on_progress"] = lambda fraction, message: _report(
                on_progress, 0.9 + 0.099 * fraction, message)
        try:
            synthesis = _synthesize(members, slots, run.choice, synth_name, hold_out, options)
        except CapabilityError as exc:
            if not report_synthesis_failure or not (exc.code or "").startswith("synth.vol3_plugin."):
                raise
            synthesis = _refusal(exc.code, str(exc))
    _redact(members, include_keys)
    proof = (synthesis or {}).get("result") or {}
    if proof.get("proven") is True:
        _report(on_progress, 0.999, "Plugin verification passed")
    elif proof.get("proven") is False:
        _report(on_progress, 0.999, "Plugin verification did not pass")
    _report(on_progress, 1.0, "Discovery complete")
    return ServiceResult.ok({
        "differential": diff.info, "warnings": list(diff.warnings),
        "sources": list(chosen), "oracle": run.choice.info,
        "plan": run.plan.to_dict() if run.plan else None, "members": members,
        "slot_agreement": agreement, "key_slots": slots, "verdict": verdict, "verdict_reason": why,
        "proven_by": _proven_by(members),
        "synthesis": synthesis, "seconds": round(time.perf_counter() - started, 3)})


__all__ = ["DEFAULT_TOP", "SOURCES", "discover_keys_result", "group_verdict", "key_slots",
           "synthesis_entries"]
