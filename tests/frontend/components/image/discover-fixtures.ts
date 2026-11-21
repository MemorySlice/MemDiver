import type { DiscoverProvenRow, DiscoverResult } from "@/api/vol3-discover";

/** A proven row; `key_id` doubles as the fake key's identity. */
export const provenRow = (over: Partial<DiscoverProvenRow>): DiscoverProvenRow => ({
  rank: 1, offset: 0, va: 0x7000, va_hex: "0x7000", length: 32, chain: "ds:aes", kind: "derived-state",
  role: "ds:aes@r1+0/32", key_id: "aaaa", fingerprint: "00000000/32", key_kind: "enc",
  low_entropy: false, sources: ["differential"], schedule_of: null, ...over,
});

/**
 * Two members (pids 20, 21) of `/case/p<pid>.mdview`: an AES key at rank 1 in both (plus the
 * schedule it leads), a residue MAC key at rank 9 (beyond the shown rows) in pid 20 only,
 * and a low-entropy keyscan key outside every region in pid 21.
 */
export const DISCOVERY: DiscoverResult = {
  differential: { mode: "image", regime: { regime: "module_relative", shape: "forked", explanation: "why" } },
  sources: ["differential", "keyscan"],
  oracle: { source: "suggested", chains: ["ds:aes", "pr:ssh"] },
  members: [
    { pid: 20, path: "/case/p20.mdview", comm: "dropbear", process_pid: 20, keys: 2, proven: [
      provenRow({ key_id: "k20" }),
      provenRow({ key_id: "s20", length: 240, schedule_of: "ds:aes@r1+0/32" }),
      provenRow({ rank: 9, va: 0x7400, va_hex: "0x7400", chain: "pr:ssh", kind: "packet-residue", key_kind: "mac", key_id: "m20" }),
    ] },
    { pid: 21, path: "/case/p21.mdview", comm: "dropbear", process_pid: 21, keys: 2, proven: [
      provenRow({ va: 0x9001, va_hex: "0x9001", key_id: "k21" }),
      provenRow({ rank: null, offset: null, va: 0xa000, va_hex: "0xa000", chain: "ks:aes", kind: "keyscan", key_id: "low21", low_entropy: true }),
    ] },
  ],
  key_slots: [],
  verdict: "recovered",
  verdict_reason: "a key was proven by an oracle from memory alone",
  seconds: 12.5,
};
