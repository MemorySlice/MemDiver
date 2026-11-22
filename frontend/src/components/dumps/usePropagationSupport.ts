import { useEffect, useState } from "react";
import { fetchPropagationSupport } from "@/api/consensus-reference";

/** `unknown` until the server answers (or when it cannot), so nothing is blocked on a guess. */
export type PropagationSupportState = "unknown" | "available" | "unavailable";

/**
 * Can a consensus over `paths` pair objects by following pointers?
 *
 * Only the server can tell: a native `.msl` and an image-extracted or
 * minidump `.msl` look alike here (`DumpEntry.format` is just `"msl"`), and
 * the build refuses `propagate` for the first. The answer comes from the same
 * check the build runs (`POST /consensus/propagation-support`), so the
 * checkbox cannot promise what the build then rejects.
 */
export function usePropagationSupport(paths: readonly string[]): PropagationSupportState {
  // Order-insensitive and comma-safe: the effect re-reads the paths from it.
  const selection = JSON.stringify([...paths].sort());
  const [answer, setAnswer] = useState<{ selection: string; state: PropagationSupportState }>(
    { selection: "", state: "unknown" },
  );

  useEffect(() => {
    const wanted: string[] = JSON.parse(selection);
    if (wanted.length < 2) return;
    let live = true;
    fetchPropagationSupport(wanted).then(
      (support) => {
        if (live) setAnswer({ selection, state: support.available ? "available" : "unavailable" });
      },
      // A preflight that fails says nothing about the dumps; the build will.
      () => {
        if (live) setAnswer({ selection, state: "unknown" });
      },
    );
    return () => {
      live = false;
    };
  }, [selection]);

  return answer.selection === selection ? answer.state : "unknown";
}
