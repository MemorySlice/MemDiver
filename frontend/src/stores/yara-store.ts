import { create } from "zustand";

import type { YaraScanResult } from "@/api/yara";

interface YaraState {
  latestScan: YaraScanResult | null;
  setLatestScan: (scan: YaraScanResult | null) => void;
}

export const useYaraStore = create<YaraState>((set) => ({
  latestScan: null,
  setLatestScan: (latestScan) => set({ latestScan }),
}));
