import { create } from "zustand";

import type { DiscoverResult } from "@/api/vol3-discover";

/** One blind-discovery job as the UI needs to re-find it after a tab switch. */
export interface DiscoverJobEntry {
  taskId: string | null;
  status: "running" | "done";
  result: DiscoverResult | null;
}

interface DiscoverJobState {
  /** Jobs by path-set key (`discoverJobKey`): survives the discover card unmounting. */
  jobs: Record<string, DiscoverJobEntry>;
  put: (key: string, entry: DiscoverJobEntry) => void;
  clear: (key: string) => void;
  reset: () => void;
}

export const useDiscoverJobStore = create<DiscoverJobState>((set) => ({
  jobs: {},
  put: (key, entry) => set((s) => ({ jobs: { ...s.jobs, [key]: entry } })),
  clear: (key) => set((s) => {
    if (!(key in s.jobs)) return s;
    const jobs = { ...s.jobs };
    delete jobs[key];
    return { jobs };
  }),
  reset: () => set({ jobs: {} }),
}));

/** The identity of a discovery: the memories it runs over (order-insensitive) plus a scope tag. */
export const discoverJobKey = (scope: string, paths: readonly string[]): string =>
  `${scope}\n${[...paths].sort().join("\n")}`;
