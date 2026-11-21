import { useCallback, useEffect } from "react";

import type { ImageJobTicket } from "@/api/image";
import type { DiscoverResult } from "@/api/vol3-discover";
import { useDiscoverJobStore, type DiscoverJobEntry } from "@/stores/discover-job-store";
import { useImageJob, type ImageJobState } from "./useImageJob";

const NO_PROGRESS = {
  pct: null, msg: null, stage: null, elapsedS: null, totalElapsedS: null, cancelling: false, error: null,
} as const;

/** The state of a job this mount did not start: what the store remembers about it. */
function stateOfEntry(entry: DiscoverJobEntry | undefined): ImageJobState<DiscoverResult> {
  if (entry?.status === "done") return { ...NO_PROGRESS, status: "done", pct: 1, result: entry.result };
  return { ...NO_PROGRESS, status: entry ? "running" : "idle", result: null };
}

/**
 * One blind discovery per path-set `key`, kept in the discover-job store: unmounting (a tab
 * switch) loses neither a finished result nor a running job, which the next mount re-attaches
 * to (the task WebSocket replays what it missed) instead of starting a second discovery.
 * The `key` is fixed for a mounted hook: mount the component with `key={jobKey}` so another
 * path set gets a fresh hook.
 */
export function useDiscoverJob(key: string) {
  const entry = useDiscoverJobStore((s) => s.jobs[key]);
  const job = useImageJob<DiscoverResult>((result) => {
    const { jobs, put } = useDiscoverJobStore.getState();
    put(key, { taskId: jobs[key]?.taskId ?? null, status: "done", result });
  });
  const { attach, start: startJob, cancel } = job;

  useEffect(() => {
    const known = useDiscoverJobStore.getState().jobs[key];
    if (known?.status === "running" && known.taskId) attach(known.taskId);
  }, [key, attach]);

  const failed = job.state.status === "cancelled" || job.state.status === "error";
  useEffect(() => {
    if (failed) useDiscoverJobStore.getState().clear(key);
  }, [failed, key]);

  const start = useCallback((submit: () => Promise<ImageJobTicket>) => startJob(async () => {
    const ticket = await submit();
    useDiscoverJobStore.getState().put(key, { taskId: ticket.task_id, status: "running", result: null });
    return ticket;
  }), [key, startJob]);

  const state = job.state.status === "idle" ? stateOfEntry(entry) : job.state;
  return { state, result: entry?.result ?? state.result, start, cancel };
}
