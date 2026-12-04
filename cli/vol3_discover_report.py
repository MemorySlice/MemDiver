"""Readable reports for the discovery producer payload."""

from pathlib import Path


def _proof_status(rows):
    if any(row.get("proven") is False for row in rows):
        return "FAIL"
    if rows and all(row.get("proven") is True for row in rows):
        return "PASS"
    return "Unavailable"


def format_report(payload, *, output=None, details=False):
    members = payload["members"]
    oracle = payload.get("oracle") or {}
    protocol = (oracle.get("params") or {}).get("protocol")
    kind = oracle.get("kind") or "automatic"
    verification = " ".join(filter(None, [protocol, kind]))
    key_records = [row for member in members for row in member.get("proven", ())
                   if row.get("schedule_of") is None]
    lines = [
        "memdiver vol3 discover",
        "",
        f"Result: {payload['verdict'].replace('_', ' ').upper()}",
        payload.get("verdict_reason") or "",
        "",
        "Discovery",
        f"  Input captures:      {len(members)}",
        f"  Proven key records:  {len(key_records)}",
        f"  Verification:        {verification}",
    ]
    synthesis = payload.get("synthesis") or {}
    result = synthesis.get("result") or {}
    verdicts = result.get("verdicts") or []
    labels = [entry["label"] for entry in synthesis.get("labels", ())]
    plugin = synthesis.get("plugin_path")
    artifacts = list(dict.fromkeys([*([plugin] if plugin else []), *result.get("export_files", ())]))
    if synthesis:
        lines.extend(["", "Synthesis", f"  Status:              {synthesis.get('status', 'unavailable')}"])
        reason = synthesis.get("reason") or synthesis.get("code")
        if reason:
            lines.append(f"  Reason:              {reason}")
        if plugin:
            lines.append(f"  Plugin written:      {Path(plugin).stem}")
        if synthesis.get("pairing") == "pointer_path":
            lines.append("  Pairing:             pointer paths")
        elif synthesis.get("pairing"):
            lines.append(f"  Pairing:             {synthesis['pairing']}")
        if labels:
            lines.append(f"  Learned labels:      {', '.join(labels)}")
        recipe = result.get("recipe") or {}
        locators = (result.get("keys") or {}).get("locators") or {}
        families = sorted(set(locators.values())) if isinstance(locators, dict) else []
        if synthesis.get("pairing") == "pointer_path" and families == ["value_path"]:
            lines.append("  Locator:             value paths")
        elif families:
            lines.append(f"  Locator:             {', '.join(families)}")
        lengths = sorted({length for row in key_records
                          if (length := row.get("length")) is not None})
        if lengths:
            lines.append(f"  Proven key lengths:  {', '.join(map(str, lengths))} bytes")
        learners = synthesis.get("learners") or []
        if learners:
            lines.append(f"  Learning captures:   {', '.join(map(str, learners))}")
        if synthesis.get("held_out") is not None:
            lines.append(f"  Held-out capture:     {synthesis['held_out']}")
        learning = [row for row in verdicts if not row.get("held_out")]
        held_out = [row for row in verdicts if row.get("held_out")]
        lines.extend(["", "Plugin verification",
                      f"  Overall:             {_proof_status(verdicts) if result.get('proven') is not False else 'FAIL'}",
                      f"  Learning captures:   {_proof_status(learning)}",
                      f"  Held-out capture:    {_proof_status(held_out)}"])
        if verdicts:
            lines.append(f"  Proven hits:         {result.get('proven_hits', 0)} across {len(verdicts)} verification targets")
            if labels and all(all(row.get("labels", {}).get(label, {}).get("hits") == 1
                                  and row["labels"][label].get("proven") for label in labels)
                              for row in verdicts):
                lines.append("  One verified hit per label in each verification target")
        for diagnostic in result.get("diagnostics") or ():
            message = diagnostic.get("message")
            if message and (details or diagnostic.get("severity") in {"warning", "error"}):
                lines.append(f"  {message}")
        if details:
            lines.extend(_capture_details(members, verdicts, labels))
            if families:
                lines.append(f"  Locator types: {', '.join(families)}")
                if all(family in {"pointer_path", "value_path"} for family in families):
                    lines.append("  YARA anchor statistics: not applicable")
            for slot in (synthesis.get("pointer_path") or {}).get("slots", ()):
                label = next((entry["label"] for entry in synthesis.get("labels", ())
                              if entry.get("slot") == slot.get("slot")), slot.get("slot"))
                lines.append(f"  {label}: {slot.get('common_paths', 0)} pointer paths "
                             f"shared by {len(slot.get('pids', ()))} learning captures")
            if recipe and not families:
                lines.append(f"  Recipe: {recipe.get('name', 'unnamed')}")
    alignment = (payload.get("differential") or {}).get("alignment") or {}
    lines.extend(["", "Coverage"])
    for message in dict.fromkeys(alignment.get("warnings") or ()):
        lines.append(f"  WARNING: {message}")
    pending = sum(member.get("not_verified", 0) for member in members)
    exhausted = sum(member.get("budget_exhausted", False) for member in members)
    if members and all("budget_exhausted" in member for member in members):
        budget = f"Exhausted in {exhausted} capture(s)" if exhausted else "No exhaustion reported for any capture"
        lines.append(f"  Discovery budget:    {budget}. Pending verifications: {pending}")
    if details:
        for diagnostic in alignment.get("diagnostics") or ():
            message = diagnostic.get("message")
            if message and diagnostic.get("code") != "alignment.private_memory_not_comparable":
                lines.append(f"  {message}")
        lines.extend(f"  {field}: {alignment[field]}" for field in
                     ("method", "bytes_compared", "bytes_discarded") if field in alignment)
        for member in members:
            lines.append(f"  Capture {member.get('pid')}: {member.get('path')} ({member.get('seconds', '?')}s)")
            for row in member.get("proven", ()):
                address = row.get("va_hex", row.get("va", "?"))
                lines.append(f"    {row.get('key_id', '')} address={address} via {row.get('chain', '?')}")
                if row.get("detail"):
                    lines.append(f"      {row['detail']}")
    if output or artifacts:
        lines.extend(["", "Written"])
        if output:
            lines.append(f"  JSON report: {output}")
        lines.extend(f"  {'Plugin' if path == plugin else 'Synthesis recipe' if path.endswith('.recipe.json') else 'Sidecar'}: {path}" for path in artifacts)
        if artifacts and not result.get("stored"):
            lines.append("  Temporary exports. Use --synth-case to store future plugins in an existing case.")
    minutes, seconds = divmod(round(payload.get("seconds", 0)), 60)
    lines.extend(["", f"Elapsed: {minutes}m {seconds:02d}s"])
    return "\n".join(lines)


def _capture_details(members, verdicts, labels):
    lines = ["", "Plugin verification by capture",
             "\t".join(["ID", "Role", "Capture", *labels])]
    for member in members:
        name = Path(member.get("path") or "").name
        pid = member.get("process_pid")
        path = member.get("path")
        matches = [row for row in verdicts if
                   (pid is not None and row.get("pid") == pid)
                   or (path and row.get("dump_path") and
                       Path(path).resolve() == Path(row["dump_path"]).resolve())]
        row = matches[0] if len(matches) == 1 else {}
        role = ("held-out" if row.get("held_out") else "learning") if row else "unknown"
        states = row.get("labels") or {}
        lines.append("\t".join([str(member.get("pid")), role, name,
                                *[_proof_status([states[label]]) if label in states
                                  else "Unavailable" for label in labels]]))
    return lines
