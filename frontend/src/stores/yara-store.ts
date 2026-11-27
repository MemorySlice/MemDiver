import { create } from "zustand";

import type { YaraScanResult } from "@/api/yara";
import type { HighlightRegion } from "./hex-store";

interface YaraState {
  latestScan: YaraScanResult | null;
  setLatestScan: (scan: YaraScanResult | null) => void;
  /** Highlight regions the YARA panel painted (so a re-run replaces only its own). */
  painted: HighlightRegion[];
  setPainted: (regions: HighlightRegion[]) => void;
}

export const useYaraStore = create<YaraState>((set) => ({
  latestScan: null,
  setLatestScan: (latestScan) => set({ latestScan }),
  painted: [],
  setPainted: (painted) => set({ painted }),
}));
