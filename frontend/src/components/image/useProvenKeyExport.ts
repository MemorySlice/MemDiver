import { useCallback, useRef, useState } from "react";

import { readKeyBytesAtVa, vaSpanStartOf } from "@/api/vol3-discover";
import { oracleOfSlot, slotPluginName, type ProvenSlot, type SlotOracle } from "./discover-slots";

/** What the synthesize dialog opens with: every member's view and ITS OWN key. */
export interface ProvenKeyExport {
  dumps: string[];
  /** One secret per dump (state only; never rendered, logged or stored). */
  secrets: string[];
  oracle: SlotOracle;
  name: string;
}

/**
 * "Export as Volatility 3 plugin" for a proven slot: read each member's key back from its
 * own memory (checked against the proof's `key_id`), then open the synthesize dialog with
 * one secret per dump. A key that cannot be read back is an error, never a blank secret.
 * One export runs at a time (`busy`), and a dump's VA span start is looked up once.
 */
export function useProvenKeyExport() {
  const [exportingSlotId, setExportingSlotId] = useState<string | null>(null);
  const [failedSlotId, setFailedSlotId] = useState<string | null>(null);
  const [prepared, setPrepared] = useState<ProvenKeyExport | null>(null);
  const spanStarts = useRef(new Map<string, Promise<number>>());
  const running = useRef(false);

  const spanStartOf = useCallback((dumpPath: string): Promise<number> => {
    const cached = spanStarts.current.get(dumpPath);
    if (cached) return cached;
    const lookup = vaSpanStartOf(dumpPath);
    spanStarts.current.set(dumpPath, lookup);
    lookup.catch(() => spanStarts.current.delete(dumpPath));
    return lookup;
  }, []);

  const start = useCallback(async (slot: ProvenSlot) => {
    if (running.current) return;
    running.current = true;
    setExportingSlotId(slot.id);
    setFailedSlotId(null);
    try {
      const secrets = await Promise.all(slot.members.map((m) => readKeyBytesAtVa(
        m.viewPath, { va: m.va, length: m.length, key_id: m.keyId }, spanStartOf)));
      if (secrets.some((s) => s === null)) {
        setFailedSlotId(slot.id);
        return;
      }
      setPrepared({
        dumps: slot.members.map((m) => m.viewPath), secrets: secrets as string[],
        oracle: oracleOfSlot(slot), name: slotPluginName(slot),
      });
    } finally {
      running.current = false;
      setExportingSlotId(null);
    }
  }, [spanStartOf]);

  const close = useCallback(() => setPrepared(null), []);
  return { exportingSlotId, failedSlotId, prepared, start, close, busy: exportingSlotId !== null };
}
