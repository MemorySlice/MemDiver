import { useCallback, useEffect, useRef, useState } from "react";

import { useDebounced } from "@/hooks/useDebounced";

export interface SliderCommit {
  /** What the slider shows: the uncommitted draft, else the committed value. */
  value: number;
  /** `value` once it has rested for `restMs`; drive expensive requests from this. */
  settled: number;
  /** Record a tick locally, without committing it. */
  change: (value: number) => void;
  /** Commit the pending draft now (pointerup, keyup, blur). */
  end: () => void;
}

/**
 * Keep a slider live on local state and commit it once per gesture: on
 * `end()`, when the draft has rested for `restMs` (so a change made without
 * pointer or key events still lands), and on unmount.
 */
export function useSliderCommit(committed: number, commit: (value: number) => void, restMs: number): SliderCommit {
  const [draft, setDraft] = useState<number | null>(null);
  const pending = useRef<number | null>(null);
  const restTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const value = draft ?? committed;
  const settled = useDebounced(value, restMs);

  const end = useCallback(() => {
    clearTimeout(restTimer.current);
    const next = pending.current;
    if (next === null) return;
    pending.current = null;
    commit(next);
    setDraft(null);
  }, [commit]);
  const change = useCallback((next: number) => {
    pending.current = next;
    setDraft(next);
    clearTimeout(restTimer.current);
    restTimer.current = setTimeout(end, restMs);
  }, [end, restMs]);

  useEffect(() => end, [end]);

  return { value, settled, change, end };
}
