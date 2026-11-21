import { describe, expect, it } from "vitest";

import {
  canExportSlot, chainsOf, discoveryAsDiffResult, oracleOfSlot, provenSlots, slotPluginName, slotsByRank,
} from "@/components/image/discover-slots";
import type { DiscoverResult } from "@/api/vol3-discover";
import { DISCOVERY } from "./discover-fixtures";

describe("provenSlots", () => {
  const slots = provenSlots(DISCOVERY);

  it("groups one key position across members and leaves schedules out", () => {
    expect(slots.map((s) => s.id)).toEqual(["enc@r1+0/32", "mac@r9+0/32", "key:low21"]);
    const aes = slots[0];
    expect(aes.members.map((m) => [m.pid, m.va, m.keyId, m.viewPath])).toEqual([
      [20, 0x7000, "k20", "/case/p20.mdview"], [21, 0x9001, "k21", "/case/p21.mdview"],
    ]);
    expect(aes.chains).toEqual(["ds:aes"]);
  });

  it("indexes slots by rank and skips keys outside every region", () => {
    const byRank = slotsByRank(slots);
    expect([...byRank.keys()]).toEqual([1, 9]);
    expect(chainsOf(slots)).toEqual(["ds:aes", "ks:aes", "pr:ssh"]);
  });

  it("refuses to export a low-entropy slot", () => {
    expect(slots.map(canExportSlot)).toEqual([true, true, false]);
  });
});

describe("oracleOfSlot", () => {
  it.each([
    [["ds:aes"], "derived-state", { kind: "derived-state", chain: "aes" }],
    [["pr:ssh"], "packet-residue", { kind: "packet-residue", protocol: "ssh" }],
    [["ks:aes"], "keyscan", { kind: "derived-state", chain: "aes" }],
    [["ks:chacha20"], "keyscan", { kind: "derived-state", chain: "chacha20-keystream" }],
    [["ks:chacha20-poly1305"], "keyscan", { kind: "packet-residue", protocol: "ssh" }],
    [["gocryptfs-gcm"], "gocryptfs-gcm", { kind: "gocryptfs-gcm" }],
  ])("%j -> %s", (chains, kind, expected) => {
    expect(oracleOfSlot({ chains, kind })).toEqual(expected);
  });
});

describe("helpers", () => {
  it("names a plugin after the slot", () => {
    expect(slotPluginName({ keyKind: "enc", rank: 32 })).toBe("memdiver_enc_r32");
    expect(slotPluginName({ keyKind: "key", rank: null })).toBe("memdiver_key");
  });

  it("turns a discovery into an empty differential result with its members", () => {
    const r = discoveryAsDiffResult(DISCOVERY);
    expect(r.candidates).toEqual([]);
    expect(r.members.map((m) => [m.pid, m.view_path])).toEqual([[20, "/case/p20.mdview"], [21, "/case/p21.mdview"]]);
    expect(r.regime.regime).toBe("module_relative");
  });
});

describe("slot labels", () => {
  it("numbers slots per kind in rank order and has no duplicate in the fixture", () => {
    const slots = provenSlots(DISCOVERY);
    expect(slots.map((s) => [s.label, s.sameKeyAs])).toEqual([["enc_1", null], ["mac_1", null], ["enc_2", null]]);
  });
});

describe("wire labels and oracles", () => {
  const wired = (): DiscoverResult => ({
    ...DISCOVERY,
    key_slots: [{
      slot: "enc@r1+0/32", rank: 1, offset: 0, length: 32, key_kind: "enc", pids: [20, 21], distinct_keys: 2,
      agreed: false, low_entropy: false, chains: ["ds:aes"], label: "enc_7",
      oracle: { kind: "packet-residue", params: { protocol: "ssh" } },
    }],
  });

  it("uses the wire label and oracle of a slot over its own derivation", () => {
    const slot = provenSlots(wired()).find((s) => s.id === "enc@r1+0/32")!;
    expect(slot.label).toBe("enc_7");
    expect(oracleOfSlot(slot)).toEqual({ kind: "packet-residue", protocol: "ssh" });
  });

  it("falls back to the first row's oracle, and to numbering without a wire label", () => {
    const result = wired();
    result.members[0].proven[2].oracle = { kind: "derived-state", params: { chain: "hmac-sha256" } };
    const slots = provenSlots(result);
    const mac = slots.find((s) => s.keyKind === "mac")!;
    expect(mac.label).toBe("mac_1");
    expect(oracleOfSlot(mac)).toEqual({ kind: "derived-state", chain: "hmac-sha256" });
  });
});
