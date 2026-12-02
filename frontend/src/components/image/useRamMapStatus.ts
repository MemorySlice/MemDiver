import { useEffect, useRef, useState } from "react";

import { readableFailure, request } from "@/api/client";

/** `GET /api/image/ram-map`: the image's captured runs and whether the mapping index is built. */
export type RamMapStatus = { capture_id: string; profiled: boolean; ready: boolean; runs: [string, string][] };

/**
 * The RAM-map status of a view, refetched when `refresh` changes (e.g. after an
 * index build). A failure goes to `onError` (readable text); an empty path asks nothing.
 */
export function useRamMapStatus(viewPath: string, refresh?: unknown, onError?: (message: string) => void) {
  const [status, setStatus] = useState<{ viewPath: string; status: RamMapStatus }>();
  const reportError = useRef(onError);
  useEffect(() => { reportError.current = onError; });
  useEffect(() => {
    if (!viewPath) return;
    const controller = new AbortController();
    const query = new URLSearchParams({ view_path: viewPath }).toString();
    void request<RamMapStatus>(`/api/image/ram-map?${query}`, { signal: controller.signal })
      .then((next) => setStatus({ viewPath, status: next })).catch((err) => {
        if (!controller.signal.aborted) reportError.current?.(readableFailure(err));
      });
    return () => controller.abort();
  }, [viewPath, refresh]);
  return status?.viewPath === viewPath ? status.status : undefined;
}
