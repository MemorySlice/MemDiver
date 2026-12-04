"""Text views over kernel WireGuard recovery results."""
from ..memdiver.wireguard_go_text import address, counted, display_path, table
from . import wireguard as wg


def reciprocal_pairs(peers, identities):
    candidates = {}
    for peer_id, local, peer, verdict, _ in peers:
        remote = identities.get(peer.remote_static, [])
        if verdict.status == wg.PROVEN and len(remote) == 1 and remote[0] != local:
            candidates.setdefault((local, remote[0]), []).append(peer_id)
    return [(ids[0], reverse[0]) for (local, remote), ids in candidates.items()
            if len(ids) == 1 and len(reverse := candidates.get((remote, local), [])) == 1
            and int(ids[0][1:]) < int(reverse[0][1:])]


def report(plugin, interfaces, details):
    local_rows, identity_material, identity_evidence, peers = [], [], [], []
    identities = {}
    for number, iface in enumerate(interfaces, 1):
        local = "I%d" % number
        local_rows.append((local, iface.name, iface.netns if iface.netns is not None else "-",
                           iface.listen_port))
        identity = iface.identity
        verdict = wg.identity_verdict(identity, plugin.guessed)
        if identity:
            if verdict.status == wg.PROVEN and wg.nonzero(identity.public):
                identities.setdefault(identity.public, []).append(local)
            identity_material.extend((local, kind, wg.b64(value))
                                     for kind, value in (("static-private", identity.private),
                                                         ("static-public", identity.public))
                                     if wg.nonzero(value))
            identity_evidence.append((local, address(identity.address), verdict.status, verdict.label))
        for peer in iface.peers:
            verdict = wg.peer_verdict(peer, plugin.guessed)
            bound = bool(plugin._psk_label(peer, verdict) == "; PSK:bound-to-proven-peer")
            peers.append(("P%d" % (len(peers) + 1), local, peer, verdict, bound))

    pairs = reciprocal_pairs(peers, identities)
    keypairs = [(peer_id, kp, plugin._keypair_verdict(kp))
                for peer_id, _, peer, _, _ in peers for kp in peer.keypairs]
    observations = [(peer_id, kp, direction, kp.key(direction))
                    for peer_id, kp, _ in keypairs for direction in ("send", "recv")
                    if wg.nonzero(kp.key(direction))]
    ephemerals = {peer_id for peer_id, _, peer, verdict, _ in peers
                  if wg.ephemeral_proven(peer, verdict)}
    bound_psks = [peer.psk for _, _, peer, _, bound in peers if bound]
    matched = {peer_id for pair in pairs for peer_id in pair}
    namespaces = {iface.netns for iface in interfaces if iface.netns is not None}
    lines = ["Summary",
             "  Interfaces:       %d in %s" % (len(interfaces), counted(len(namespaces), "network namespace")),
             "  Peer records:     %d" % len(peers),
             "  Matched pairs:    %d reciprocal %s%s" % (
                 len(pairs), "pair" if len(pairs) == 1 else "pairs",
                 ", represented by " + ", ".join(" and ".join(pair) for pair in pairs) if pairs else ""),
             *["  Additional peer:  %s%s" % (
                 peer_id, ", with a handshake initiation in progress" if peer.state == 1 else "")
               for peer_id, _, peer, _, _ in peers if peer_id not in matched],
             "",
             "  Transport keys:   %s, %s, %s" %
             (counted(len(keypairs), "keypair record"), counted(len(observations), "key observation"),
              counted(len({value for _, _, _, value in observations}), "distinct value")),
             "  Ephemeral keys:   %d verified" % len(ephemerals),
             "  Preshared keys:   %s, %s" %
             (counted(len(bound_psks), "peer-bound observation"), counted(len(set(bound_psks)), "distinct value"))]

    def section(title, headers, rows):
        lines.extend(["", title, ""] + table(headers, rows))

    section("Interfaces", ("ID", "Interface", "NetNS", "Listen port"), local_rows)
    overview = []
    for peer_id, local, peer, verdict, _ in peers:
        slots = [item for name, _, item in keypairs if name == peer_id]
        directions = [plugin._direction_status(kp, direction)
                      for name, kp, direction, _ in observations if name == peer_id]
        if directions and all(status == wg.PROVEN for status in directions) and all(
                item.status == wg.PROVEN for item in slots):
            proof = "Packet oracle"
        elif directions:
            proof = "%d/%d packet-verified" % (directions.count(wg.PROVEN), len(directions))
        else:
            proof = "Ephemeral: O_ck" if peer_id in ephemerals else verdict.status
        overview.append((peer_id, local, peer.endpoint or "-", ", ".join(peer.allowed_ips) or "-",
                         ",".join(kp.slot for kp in peer.keypairs) or "none reported", proof))
    section("Peers", ("Peer", "Local", "Remote endpoint", "Allowed IPs", "Transport slots",
                      "Verification"), overview)
    lines.extend(["", "Handshake state"])
    states = {}
    for peer_id, _, peer, _, _ in peers:
        state = peer.state_name
        if peer.state == 1:
            state += ", in flight, %s reported" % counted(peer.attempts, "attempt")
        elif peer.keypairs:
            state += ", transport keys reported in " + ", ".join(kp.slot for kp in peer.keypairs)
        states.setdefault(state, []).append(peer_id)
    lines.extend("  %s: %s" % (", ".join(ids), state) for state, ids in states.items())
    if not states:
        lines.append("  None reported")
    lines.extend(["", "Preshared keys"])
    if len(bound_psks) > 1 and len(set(bound_psks)) == 1:
        lines.append("  %s: same value, bound to verified peers" %
                     ", ".join(peer_id for peer_id, _, _, _, bound in peers if bound))
    else:
        lines.extend("  %s: bound to verified peer" % peer_id
                     for peer_id, _, _, _, bound in peers if bound)
    if any(wg.nonzero(peer.psk) for _, _, peer, _, _ in peers):
        lines.append("  No independent PSK verification reported")
    lines.extend("  %s: %s" % (peer_id, psk_status(peer, False))
                 for peer_id, _, peer, _, bound in peers if not bound)
    if not peers:
        lines.append("  None reported")
    if not details:
        return lines

    lines.extend(["", "Detailed results: all interfaces and peers"])
    section("Identity material", ("Local", "Kind", "Value (Base64)"), identity_material)
    section("Identity provenance", ("Local", "Identity row Offset(V)", "Status", "Evidence"),
            identity_evidence)
    section("Peer identities", ("Peer", "Local", "Remote public key"),
            [(peer_id, local, wg.b64(peer.remote_static) or "-")
             for peer_id, local, peer, _, _ in peers])
    lines.extend(["", "Correlation"])
    for peer_id, _, peer, _, _ in peers:
        matches = identities.get(peer.remote_static, [])
        lines.append("  %s remote identity: %s" % (peer_id, ", ".join(matches) or "no verified local match"))
    section("Handshake records", ("Peer", "State", "Local index", "Remote index", "Row Offset(V)"),
            [(peer_id, peer.state_name, address(peer.local_index or None),
              address(peer.remote_index or None), address(peer.address))
             for peer_id, _, peer, _, _ in peers])
    for peer_id, _, peer, _, _ in peers:
        if peer.state == 1:
            lines.extend(["", "%s initiation" % peer_id,
                          "  Progress:       in flight",
                          "  Attempts:       %d reported" % peer.attempts,
                          "  Remote index:   %s" % (address(peer.remote_index) if peer.remote_index
                                                   else "not reported"),
                          "  Transport keys: %s" % (", ".join(kp.slot for kp in peer.keypairs)
                                                    or "no keypair reported")])
    material = []
    for peer_id, _, peer, _, bound in peers:
        if wg.nonzero(peer.psk):
            material.append((peer_id, "preshared", wg.b64(peer.psk), psk_status(peer, bound)))
        if wg.nonzero(peer.ephemeral):
            material.append((peer_id, "ephemeral", wg.b64(peer.ephemeral),
                             "O_ck" if peer_id in ephemerals else "unverified"))
    section("Handshake material", ("Peer", "Kind", "Value (Base64)", "Verification"), material)

    section("Transport keypair state",
            ("Peer", "Slot", "Local index", "Remote index", "Initiator", "Born(s)", "Age(s)", "Valid"),
            [(peer_id, kp.slot, address(kp.local_index or None), address(kp.remote_index or None),
              "-" if kp.initiator is None else "yes" if kp.initiator else "no",
              "%.1f" % (kp.send_birth / 1e9) if kp.send_birth else "-",
              "%.0f" % ((plugin.boot_now - kp.send_birth) / 1e9)
              if kp.send_birth and plugin.boot_now is not None else "-",
              str(kp.send_valid and kp.recv_valid).lower())
             for peer_id, kp, _ in keypairs])
    lines.extend(["", "Born(s) gives seconds after boot. Age(s) is relative to the capture.",
                  "Valid is runtime validity, separate from forensic verification."])
    section("Transport key material", ("Peer", "Slot", "Direction", "Value (Base64)", "Status"),
            [(peer_id, kp.slot, "receive" if direction == "recv" else direction,
              wg.b64(value), plugin._direction_status(kp, direction))
             for peer_id, kp, direction, value in observations])
    lines.extend(["", "Directions are relative to the peer's local interface."])
    for left, right in pairs:
        for _, first, _ in (row for row in keypairs if row[0] == left):
            mirrored = [other for name, other, _ in keypairs if name == right
                        and first.local_index and first.remote_index
                        and first.local_index == other.remote_index and first.remote_index == other.local_index
                        and wg.nonzero(first.send_key) and wg.nonzero(first.recv_key)
                        and first.send_key == other.recv_key and first.recv_key == other.send_key]
            if len(mirrored) == 1:
                lines.append("  %s %s and %s %s: send and receive keys match in both directions" %
                             (left, first.slot, right, mirrored[0].slot))
    section("Transport provenance", ("Peer", "Slot", "Keypair row Offset(V)", "Status", "Evidence"),
            [(peer_id, kp.slot, address(kp.address), verdict.status,
              verdict.label + plugin._transport_note()) for peer_id, kp, verdict in keypairs])
    section("Peer verification evidence", ("Peer", "Status", "Evidence"),
            [(peer_id, verdict.status, verdict.label + plugin._psk_label(peer, verdict)
              + wg.ephemeral_label(peer, verdict)) for peer_id, _, peer, verdict, _ in peers])
    lines.extend(["", "Offsets identify the structures reported by the original rows."])
    return lines


def psk_status(peer, bound):
    if bound:
        return "Peer binding"
    if peer.psk is None:
        return "unreadable"
    return "unverified" if wg.nonzero(peer.psk) else "none"
