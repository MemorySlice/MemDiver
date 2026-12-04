"""Terminal views of the discovery producer's evidence and the final plugin write."""

import re
from collections import Counter

UNAVAILABLE = "unavailable"
METHODS = {"ds:aes": "AES key schedule", "ds:hmac-sha256": "HMAC-SHA256 derived state",
           "ks:aes": "AES schedule (keyscan)"}


def _count(number, noun):
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _ratio(part, total):
    percent = f"{100 * part / total:.1f}%" if total else UNAVAILABLE
    return f"{part:,} / {total:,} bytes ({percent})"


def _slot_key(site, row):
    return site.get("rank"), site.get("offset"), row.get("length"), row.get("key_kind")


def _member_name(member, dumps):
    if dumps:
        pid = member.get("process_pid")
        return f"dump {member['pid']}" + (f" (PID {pid})" if pid is not None else "")
    return f"PID {member['pid']}"


def _proof(values):
    if any(v is False for v in values):
        return "FAIL"
    return "PASS" if values and all(v is True for v in values) else UNAVAILABLE


def _held_out(result, labels):
    targets = [v for v in result.get("verdicts", ()) if v.get("held_out")]
    states = []
    for target in targets:
        states.append(_target_proof(target, target))
        # Multi-label verification checks each emitted label. Single-key recipes
        # can have just a target verdict and no per-label breakdown.
        checks = target.get("labels") or {}
        if checks or len(labels) > 1:
            states.extend(checks.get(label, {}).get("proven") for label in labels)
    if result.get("held_out_proven") is False:
        states.append(False)
    return _proof(states), targets


def _target_proof(target, check):
    if target.get("pid_honoured") is False or target.get("error"):
        return False
    return check.get("proven")


def _coverage(payload):
    alignment = payload.get("differential", {}).get("alignment") or {}
    members = payload.get("members", ())
    lines = []
    for diagnostic in alignment.get("diagnostics", ()):
        if diagnostic.get("code") == "consensus_private_frames":
            data = diagnostic.get("details") or {}
            if data.get("private_bytes") is not None and data.get("captured_bytes") is not None:
                lines.append("Private frames selected for differential: " +
                             _ratio(data["private_bytes"], data["captured_bytes"]))
                if data.get("excluded_bytes") is not None:
                    lines.append("Frames excluded from differential: " +
                                 _ratio(data["excluded_bytes"], data["captured_bytes"]))
    compared, discarded, n = (alignment.get(k) for k in ("bytes_compared", "bytes_discarded", "n_sources"))
    if None not in (compared, discarded, n):
        total = compared * n + discarded
        lines.append(f"Initial differential alignment ({alignment.get('method', UNAVAILABLE)}): "
                     f"{compared:,} bytes/member × {n} = " + _ratio(compared * n, total))
        lines.append("Outside initial alignment: " + _ratio(discarded, total))
    scans = [m.get("keyscan") or {} for m in members]
    if scans and all(s.get("bytes_scanned") is not None and s.get("bytes_total") is not None for s in scans):
        lines.append("Keyscan of readable memory: " +
                     _ratio(sum(s["bytes_scanned"] for s in scans), sum(s["bytes_total"] for s in scans)))
    return lines


def _diagnostics(payload, write):
    alignment = payload.get("differential", {}).get("alignment") or {}
    messages = list(alignment.get("warnings") or ())
    result = (payload.get("synthesis") or {}).get("result") or {}
    for item in [*payload.get("warnings", ()), *alignment.get("diagnostics", ()),
                 *result.get("diagnostics", ())]:
        if item.get("code") == "synth.vol3_plugin.plugin_dir_is_temporary" and write:
            continue  # Refers to the producer's intermediate emission directory.
        if item.get("message"):
            messages.append(f"{item.get('code', 'warning')}: {item['message']}")
    return list(dict.fromkeys(messages))


def _outcome(payload, write, held_status):
    verdict = payload.get("verdict", UNAVAILABLE).replace("_", " ")
    if write and write[1] != "written":
        return f"{verdict.upper()} / SYNTHESIS REFUSED"
    synth_result = (payload.get("synthesis") or {}).get("result") or {}
    if write and (held_status != "PASS" or synth_result.get("proven") is False
                  or (synth_result.get("keys") or {}).get("refused")):
        return f"{verdict.upper()} / PARTIAL SYNTHESIS"
    if any(m.get("budget_exhausted") or m.get("not_verified") or
           (m.get("keyscan") or {}).get("complete") is False for m in payload.get("members", ())):
        return f"{verdict.upper()} / PARTIAL COVERAGE"
    if verdict == "recovered" and any(not m.get("proven") for m in payload.get("members", ())):
        return "PARTIAL RECOVERY"
    return verdict.upper()


def refused(row):
    return [f"Result: REFUSED ({row[1]})", f"  {row[-1]}", ""]


def _observation_groups(members, matched_slots, synth, dumps):
    additional = Counter()
    observations = []
    processes = []
    for m in members:
        name = _member_name(m, dumps)
        keys = [k for k in m.get("proven", ()) if k.get("schedule_of") is None]
        matched = 0
        for key in keys:
            sites = key.get("regions") or [key]
            candidates = (matched_slots.get(_slot_key(site, key)) for site in sites)
            matches = [slot for slot in candidates if slot and m["pid"] in slot.get("pids", ())]
            if matches:
                matched += 1
            else:
                additional[key.get("chain", "unknown")] += 1
            observations.append((name, key, matches))
        role = ""
        if m["pid"] in synth.get("learners", ()):
            role = ", locator learner"
        elif m["pid"] == synth.get("held_out"):
            role = ", held out of locator learning"
        processes.append(f"  {name}: {_count(len(keys), 'observation')}, {matched} matched{role}")
    return observations, additional, processes


def _state_hits(key):
    if key.get("state_hits") is not None:
        return key["state_hits"]
    # Older producer payloads carry this count only in the derived-state verdict.
    match = re.fullmatch(r"derived-state:[^;]+; (\d+) hit\(s\)", key.get("detail") or "")
    return int(match[1]) if match else UNAVAILABLE


def group_report(group, payload, write, details):
    members = payload.get("members", ())
    slots = payload.get("key_slots", ())
    matched_slots = {_slot_key(s, s): s for s in slots if s.get("agreed")}
    synth = payload.get("synthesis") or {}
    result = synth.get("result") or {}
    labels = [s["label"] for s in synth.get("labels", ())]
    held_status, targets = _held_out(result, labels)
    dumps = payload.get("differential", {}).get("mode") == "dumps"
    observations, additional, processes = _observation_groups(members, matched_slots, synth, dumps)
    count = len(observations)
    lines = [f"Result: {_outcome(payload, write, held_status)}", f"  {payload.get('verdict_reason', '')}",
             "", f"Discovery ({group})",
             f"  {_count(count, 'key observation')} across {len(members)} {'captures' if dumps else 'processes'}",
             f"  {_count(count - sum(additional.values()), 'observation')} in {_count(len(matched_slots), 'matched slot')}"]
    if additional:
        lines.append("  Additional observations: " + ", ".join(
            f"{n} ({METHODS.get(chain, chain)})" for chain, n in sorted(additional.items())))
    candidates = payload.get("differential", {}).get("num_candidates")
    if candidates is not None:
        lines.append(f"  Ranked differential regions: {candidates}")
    methods = payload.get("proven_by") or []
    if methods:
        lines.append("  Verification: " + ", ".join(METHODS.get(m, m) for m in methods))
    lines.extend(["", "Processes", *processes, "", "Synthesis"])
    if write is None:
        lines.append("  Not requested")
    elif write[1] == "written":
        lines.append(f"  Plugin written: {write[7]}")
    else:
        lines.append(f"  Refused ({write[1]}): {write[-1]}")
    if labels:
        lines.append(f"  Pairing: {synth.get('pairing', UNAVAILABLE)}   Labels: {', '.join(labels)}")
    locators = (result.get("keys") or {}).get("locators") or {}
    if locators:
        lines.append("  Learned locators: " + ", ".join(sorted(set(locators.values()))))
    if synth.get("held_out") is not None:
        lines.append(f"  Held-out verification ({synth['held_out']}): {held_status}")
    lines.extend(["", "Diagnostics"])
    lines.extend("  " + msg for msg in (_diagnostics(payload, write) or ["None reported"]))
    lines.append("")
    extra = _details(group, payload, observations, targets) if details else []
    return lines, extra


def _details(group, payload, observations, targets):
    members = payload.get("members", ())
    dumps = payload.get("differential", {}).get("mode") == "dumps"
    synth = payload.get("synthesis") or {}
    labels = [s["label"] for s in synth.get("labels", ())]
    extra = ["Details (" + group + ")", "Key observations",
             "  Fingerprints are the first 16 hexadecimal digits of SHA-256 over the stored bytes."]
    for name, key, matches in observations:
        label = ", ".join(s.get("label") or s["slot"] for s in matches) or "additional"
        extra.append(f"  {name}  {hex(key['va'])}  {key['length']} bytes  {key.get('key_id', UNAVAILABLE)}  {label}")
        extra.append(f"    {key.get('role', '-')}  sources={'+'.join(key.get('sources') or ())}  "
                     f"state hits={_state_hits(key)}")
        for proof in dict.fromkeys([key.get("detail"), key.get("keyscan_detail")]):
            if proof:
                extra.append("    " + proof)
    extra.extend(["", "Slot definitions"])
    for slot in payload.get("key_slots", ()):
        extra.append(f"  {slot.get('label', '-')}  {slot['slot']}  "
                     f"members={','.join(map(str, slot.get('pids', ())))}  "
                     f"distinct values={slot.get('distinct_keys', UNAVAILABLE)}  "
                     f"verification={'+'.join(slot.get('chains', ())) or UNAVAILABLE}")
    if labels:
        for entry in synth["labels"]:
            spec = entry.get("oracle") or {}
            extra.append(f"  Recipe {entry['label']}: {entry.get('slot', UNAVAILABLE)}  "
                         f"verification={spec.get('kind', UNAVAILABLE)}")
    extra.append("  Protocol direction requires independent session evidence.")
    extra.extend(["", "Coverage"])
    extra.extend("  " + line for line in (_coverage(payload) or [UNAVAILABLE]))
    for m in members:
        scan = m.get("keyscan") or {}
        if scan.get("bytes_scanned") is not None and scan.get("bytes_total") is not None:
            extra.append(f"  {_member_name(m, dumps)} keyscan: " + _ratio(scan["bytes_scanned"], scan["bytes_total"]))
        if "budget_exhausted" in m:
            extra.append(f"    Sweep budget exhausted: {m['budget_exhausted']}. "
                         f"Pending verifications: {m.get('not_verified', UNAVAILABLE)}")
    if synth:
        extra.extend(["", "Held-out verification by label"])
        for target in targets or [{}]:
            held = synth.get("held_out")
            name = _member_name({"pid": held}, dumps) if held is not None else UNAVAILABLE
            for label in labels:
                check = (target.get("labels") or {}).get(label, {})
                extra.append(f"  {name}  {label}: "
                             f"{_proof([_target_proof(target, check)])}  hits={check.get('hits', UNAVAILABLE)}  "
                             f"{', '.join(check.get('oracles', ())) or UNAVAILABLE}")
        if not labels:
            extra.append("  " + UNAVAILABLE)
    return extra
