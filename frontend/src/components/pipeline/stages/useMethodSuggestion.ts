/**
 * Ask the server which reduction method the selected dumps call for.
 *
 * Debounced so a burst of dump-list edits sends one probe, and keyed to the
 * dump list so a late answer for an earlier selection is never shown. A
 * failure is silent: the suggestion is a convenience, never a gate.
 */

import { useEffect, useState } from "react";

import type { MethodSuggestion } from "@/api/pipeline";
import { suggestPipelineMethod } from "@/api/pipeline";
import { useDebounced } from "@/hooks/useDebounced";

export const METHOD_SUGGESTION_DEBOUNCE_MS = 400;

/** Fewer dumps than this cannot run a heap method, so nothing is asked. */
const MIN_DUMPS = 2;

interface Answer {
  key: string;
  suggestion: MethodSuggestion;
}

export function useMethodSuggestion(sourcePaths: string[]): MethodSuggestion | null {
  const key = sourcePaths.length >= MIN_DUMPS ? JSON.stringify(sourcePaths) : "";
  const settledKey = useDebounced(key, METHOD_SUGGESTION_DEBOUNCE_MS);
  const [answer, setAnswer] = useState<Answer | null>(null);

  useEffect(() => {
    if (!settledKey) return;
    const controller = new AbortController();
    suggestPipelineMethod(JSON.parse(settledKey) as string[], controller.signal)
      .then((suggestion) => {
        if (!controller.signal.aborted) setAnswer({ key: settledKey, suggestion });
      })
      .catch(() => {});
    return () => controller.abort();
  }, [settledKey]);

  return answer?.key === key && key ? answer.suggestion : null;
}
