import { create } from "zustand";

import type { KeyMapScan } from "@/components/keyfinders/key-map-scan";

interface KeyFinderState {
  latestImageScan: KeyMapScan | null;
  setLatestImageScan: (scan: KeyMapScan | null) => void;
  /** Bumped by "verify with oracle"; the workspace opens the Verify Key tab on a change. */
  verifyRequestSeq: number;
  requestVerifyTab: () => void;
}

export const useKeyFinderStore = create<KeyFinderState>((set) => ({
  latestImageScan: null,
  setLatestImageScan: (latestImageScan) => set({ latestImageScan }),
  verifyRequestSeq: 0,
  requestVerifyTab: () => set((s) => ({ verifyRequestSeq: s.verifyRequestSeq + 1 })),
}));
