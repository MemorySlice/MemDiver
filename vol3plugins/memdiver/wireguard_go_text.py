"""Human-readable report from the existing WireGuard Go recovery evidence."""
import os

from . import wireguard_go_engine as engine

LABELS = {
    engine.PROVEN_ID: "X25519 public",
    engine.PROVEN_DH: "X25519 DH",
    engine.PROVEN_PKT: "Packet oracle",
    engine.BOUND_PSK: "Peer binding",
    engine.PROVEN_CK: "Noise chaining key",
}
LEGEND = {
    engine.PROVEN_ID: "The static private key derives the adjacent stored public key.",
    engine.PROVEN_DH: "X25519(static_private, remoteStatic) matches precomputedStaticStatic.",
    engine.PROVEN_PKT: "The transport key authenticates retained ciphertext.",
    engine.BOUND_PSK: "The handshake binds the PSK to a verified peer. No independent PSK verification.",
    engine.PROVEN_CK: "The recovered material contributes to the recomputed Noise chaining key.",
}


def counted(number, noun, plural=None):
    return "%d %s" % (number, noun if number == 1 else plural or noun + "s")


def table(headers, rows):
    if not rows:
        return ["  None reported"]
    cells = [headers] + [tuple(map(str, row)) for row in rows]
    widths = [max(map(len, column)) for column in zip(*cells)]
    return ["  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
            for row in cells]


def display_path(path):
    relative = os.path.relpath(path)
    if relative == os.pardir or relative.startswith(os.pardir + os.sep):
        return os.path.normpath(path)
    return relative


def address(value):
    return "-" if value is None else hex(value)


def pid(target):
    return "-" if target.pid is None else str(target.pid)


def peer_groups(peers):
    """Match only reciprocal, DH-verified identities from distinct processes."""
    groups = []
    remaining = list(peers)
    while remaining:
        target, handshake = remaining.pop(0)
        reciprocal = next((index for index, (other, reverse) in enumerate(remaining)
                           if target.pid is not None and other.pid is not None
                           and target.pid != other.pid and handshake.dh and reverse.dh
                           and handshake.identity.public == reverse.remote_static
                           and handshake.remote_static == reverse.identity.public), None)
        group = [(target, handshake)]
        if reciprocal is not None:
            group.append(remaining.pop(reciprocal))
        groups.append(group)
    return groups


def overview(groups, slots):
    rows, matches = [], []
    for number, group in enumerate(groups, 1):
        processes = " <-> ".join(pid(target) for target, _ in group)
        has_keypairs = False
        for slot in slots:
            pairs = [kp for _, hs in group for kp in hs.keypairs if kp.slot == slot]
            if not pairs:
                continue
            has_keypairs = True
            records = [(kp, direction) for kp in pairs for direction in ("send", "recv")
                       if kp.key(direction) is not None]
            verified = sum(engine.direction_proven(kp, direction) for kp, direction in records)
            verdict = ("Packet oracle" if records and verified == len(records) else
                       "%d/%d packet-verified" % (verified, len(records)))
            rows.append((number, processes, slot, len(records), verdict))
            if len(group) == len(pairs) == 2:
                left, right = pairs
                if all((left.send, left.recv)) and left.send == right.recv and left.recv == right.send:
                    matches.append("  %s %s: send and receive keys match in both directions"
                                   % (processes, slot))
        if not has_keypairs:
            rows.append((number, processes, "-", 0, "X25519 DH" if group[0][1].dh else "Rejected"))
    return table(("Peer", "Processes", "Generation", "Transport records", "Verification"), rows), matches


def report(results, details):
    results = sorted(results, key=lambda item: (item[0].pid is None, item[0].pid or 0))
    material = [(target, row) for target, analysis in results for row in analysis.rows]
    peers = [(target, hs) for target, analysis in results for hs in engine.dedup(analysis.handshakes)]
    groups = peer_groups(peers)
    slots = [slot for slot, _ in engine.LAYOUT.peer_keypairs
             if any(kp.slot == slot for _, hs in peers for kp in hs.keypairs)]
    pairs = sum(len(group) == 2 for group in groups)
    peer_table, matches = overview(groups, slots)
    lines = ["Summary"] if details else []
    indent = "  " if details else ""
    lines.extend(indent + line for line in [
        "Processes:        %s" % (
            counted(len(results), "wireguard-go process", "wireguard-go processes")
            if results and all(t.name == "wireguard-go" for t, _ in results)
            else counted(len(results), "process", "processes") + " analyzed"),
        "Peer pairs:       %d" % pairs,
        "Key generations:  %s" % (", ".join(slots) or "none"),
    ])
    counts = material_counts(material)
    if details:
        lines.extend(["  Material records: %d" % len(material), ""] + counts)
        lines.extend(["", "Peer overview", ""] + peer_table)
        lines.extend(detail_sections(results, material, peers, matches))
    else:
        lines.extend([""] + peer_table + ["", "Identities:"])
        identities = ["  PID %s: static private key verified against the stored public key"
                      % pid(target) for target, row in material if row.proven == engine.PROVEN_ID]
        lines.extend(identities or ["  None verified"])
        psks = [row for _, row in material if row.kind == "preshared"]
        bound = [row for row in psks if row.proven == engine.BOUND_PSK]
        lines.extend(["", "Peer association:",
                      "  %d reciprocal %s with X25519 DH consistency"
                      % (pairs, "pair" if pairs == 1 else "pairs"),
                      "", counts[2].lstrip()] + matches + ["", counts[3].lstrip()])
        if len(bound) > 1 and len({row.key for row in bound}) == 1:
            lines.append("  Same value recovered from the listed peer-bound records")
        lines.extend(line.strip() for line in counts[4:])
        lines.extend(["", "Material records: %d" % len(material)])
        for label, kinds in [
            ("Static private keys", ("static-private",)),
            ("Peer public keys", ("peer-public",)),
            ("Preshared keys", ("preshared",)),
            ("Transport keys", ("send", "receive")),
            ("Ephemeral private keys", ("ephemeral-private",)),
        ]:
            count = sum(row.kind in kinds for _, row in material)
            if count or label != "Ephemeral private keys":
                lines.append("  %-20s %d" % (label + ":", count))
    return lines


def material_counts(material):
    rows = [row for _, row in material]
    static = [row for row in rows if row.kind == "static-private"]
    public = [row for row in rows if row.kind == "peer-public"]
    transport = [row for row in rows if row.kind in ("send", "receive")]
    verified = [row for row in transport if row.proven == engine.PROVEN_PKT]
    psks = [row for row in rows if row.kind == "preshared"]
    bound = sum(row.proven == engine.BOUND_PSK for row in psks)
    checked = sum(row.proven == engine.PROVEN_CK for row in psks)
    lines = [
        "  Static private keys:  %d verified against stored public keys (%s)"
        % (sum(row.proven == engine.PROVEN_ID for row in static), counted(len(static), "record")),
        "  Peer public keys:     %d verified by X25519 DH consistency (%s)"
        % (sum(row.proven == engine.PROVEN_DH for row in public), counted(len(public), "record")),
        "  Transport keys:       %s, %s (%s)"
        % (counted(len(verified), "verified record"),
           counted(len({row.key for row in verified}), "distinct value"), counted(len(transport), "record")),
        "  Preshared keys:       %s, %s (%s)"
        % (counted(bound, "peer-bound record"), counted(len({row.key for row in psks}), "distinct value"),
           counted(len(psks), "record")),
    ]
    if psks:
        lines.append("                        %s" % (
            counted(checked, "PSK record") + " verified by Noise chaining key" if checked
            else "No independent PSK verification reported"))
    return lines


def detail_sections(results, material, peers, matches):
    identities = [(pid(t), t.name or "-", engine.b64(i.public))
                  for t, analysis in results for i in analysis.identities.values()]
    rows = [(pid(t), r.kind, r.slot or "-", engine.b64(r.key),
             address(r.addresses[0] if r.addresses else None),
             LABELS.get(r.proven, r.proven), len(r.addresses)) for t, r in material]
    keypairs = [(t, hs, kp) for t, hs in peers for kp in hs.keypairs]
    states = [(pid(t), kp.slot, address(kp.local_index), address(kp.remote_index),
               address(kp.address), "yes" if kp.initiator else "no", engine.b64(hs.remote_static))
              for t, hs, kp in keypairs]
    packets = []
    for target, hs, kp in keypairs:
        for direction, label in (("send", "send"), ("recv", "receive")):
            evidence = kp.packets.get(direction)
            if evidence:
                packets.append((pid(target), kp.slot, label, evidence["counter"],
                                address(evidence["receiver_index"]), address(evidence["va"]),
                                evidence["copies"], evidence["search"]))
    provenance = list(dict.fromkeys((pid(t), t.scope, r.kind, r.locator) for t, r in material))
    sections = [
        ("Local identities", ("PID", "Process", "Public key"), identities, []),
        ("Recovered material", ("PID", "Kind", "Slot", "Value (Base64)", "Address",
                                "Verification", "Copies"), rows,
         ["Addresses are virtual within the listed process. Directions are relative to that process."]),
        ("Keypair state", ("PID", "Slot", "Local index", "Remote index", "Keypair address",
                           "Initiator", "Peer public key"), states, matches),
        ("Packet evidence", ("PID", "Slot", "Direction", "Counter", "Receiver index",
                             "Packet address", "Packet copies", "Association"), packets,
         ["Packet oracle: O_pkt", "Packet copies count ciphertext residues."] if packets else []),
        ("Recovery provenance", ("PID", "Scope", "Material", "Locator"), provenance,
         structure_checks(results, peers)),
    ]
    lines = []
    for heading, headers, records, notes in sections:
        lines.extend(["", heading, ""] + table(headers, records))
        if notes:
            lines.extend([""] + notes)
    lines.extend(["", "Verification legend"])
    verdicts = {row.proven for _, row in material}
    for verdict, label in LABELS.items():
        if verdict in verdicts:
            lines.extend(["", label, "  " + LEGEND[verdict], "  Original label: " + verdict])
    if not verdicts.intersection(LABELS):
        lines.append("  No verification proofs reported")
    return lines


def structure_checks(results, peers):
    lines = ["  PID %s Device.staticIdentity: %s" % (pid(t), address(i.struct_address))
             for t, analysis in results for i in analysis.identities.values()
             if i.struct_address is not None]
    for target, handshake in peers:
        trust = ("Peer.device back-pointer and O_mac1 passed" if handshake.trusted
                 else "adjacency fallback")
        lines.append("  PID %s peer %s: %s; handshake %s" %
                     (pid(target), address(handshake.address), trust, handshake.state_name))
    return lines
