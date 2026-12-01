import { useCallback, useEffect, useMemo, useRef } from "react";

/** One request handed out by {@link useLatestRequest}. */
export interface LatestRequest {
  /** Pass to the fetch: it aborts when a newer request starts or the owner unmounts. */
  signal: AbortSignal;
  /** True while this is still the newest request and the owner is mounted. */
  isCurrent: () => boolean;
}

/** True for the rejection an aborted fetch produces, which is never a user-visible failure. */
export function isAbortError(error: unknown): boolean {
  // Not `instanceof Error`: a DOMException is not one in every runtime (jsdom).
  return typeof error === "object" && error !== null && (error as { name?: unknown }).name === "AbortError";
}

/**
 * "Newest request wins" for a component or hook.
 *
 * `begin()` aborts whatever request is still in flight and hands out a new
 * `{ signal, isCurrent }`. A reply must only touch state while `isCurrent()`:
 * an older reply that lands late (or a fetch that ignores its signal) is then
 * dropped instead of overwriting the newer one. `abort()` retires the current
 * request without starting another, and unmounting does the same.
 *
 * Unmounting does not poison the hook: StrictMode's mount→unmount→mount keeps
 * working, a `begin()` after remount hands out a live request as usual.
 */
export function useLatestRequest() {
  const controllerRef = useRef<AbortController | null>(null);

  const abort = useCallback(() => {
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, []);

  useEffect(() => abort, [abort]);

  const begin = useCallback((): LatestRequest => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    return {
      signal: controller.signal,
      isCurrent: () => controllerRef.current === controller && !controller.signal.aborted,
    };
  }, []);

  return useMemo(() => ({ begin, abort }), [begin, abort]);
}
