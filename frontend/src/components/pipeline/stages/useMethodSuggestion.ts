/**
 * Ask the server which reduction method the selected dumps call for.
 *
 * Debounced so a burst of dump-list or key-material edits sends one probe, and
 * keyed to the dump list plus the key material so a late answer for an earlier
 * selection is never shown. The key material is the run's (``keyInputs``,
 * never persisted): an encrypted ``.msl`` cohort is probed decrypted, so the
 * hint names the keyed run's method instead of "encrypted, positional". A
 * failure (a key file not found yet, say) is silent: the suggestion is a
 * convenience, never a gate.
 */

import { useEffect, useState } from "react";

import type { MethodSuggestion, PipelineKeyMaterialFields } from "@/api/pipeline";
import { suggestPipelineMethod } from "@/api/pipeline";
import { useDebounced } from "@/hooks/useDebounced";
import { keyMaterialBody } from "@/stores/pipeline-run-request";
import { usePipelineStore } from "@/stores/pipeline-store";

export const METHOD_SUGGESTION_DEBOUNCE_MS = 400;

/** Fewer dumps than this cannot run a heap method, so nothing is asked. */
const MIN_DUMPS = 2;

interface Answer {
  key: string;
  suggestion: MethodSuggestion;
}

interface Probe {
  paths: string[];
  keyMaterial: PipelineKeyMaterialFields;
}

export function useMethodSuggestion(sourcePaths: string[]): MethodSuggestion | null {
  const keyInputs = usePipelineStore((s) => s.keyInputs);
  const key = sourcePaths.length >= MIN_DUMPS
    ? JSON.stringify({ paths: sourcePaths, keyMaterial: keyMaterialBody(keyInputs) } satisfies Probe)
    : "";
  const settledKey = useDebounced(key, METHOD_SUGGESTION_DEBOUNCE_MS);
  const [answer, setAnswer] = useState<Answer | null>(null);

  useEffect(() => {
    if (!settledKey) return;
    const controller = new AbortController();
    const { paths, keyMaterial } = JSON.parse(settledKey) as Probe;
    suggestPipelineMethod(paths, controller.signal, keyMaterial)
      .then((suggestion) => {
        if (!controller.signal.aborted) setAnswer({ key: settledKey, suggestion });
      })
      .catch(() => {});
    return () => controller.abort();
  }, [settledKey]);

  return answer?.key === key && key ? answer.suggestion : null;
}
