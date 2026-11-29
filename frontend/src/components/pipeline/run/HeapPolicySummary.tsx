/**
 * The heap policy a run's reduction actually ran under and where it came from
 * (`summary["heap_policy_effective"]` / `["heap_policy_source"]`,
 * app/pipeline/heap_policy_auto.py), plus the floor-0 `user_data` fallback
 * re-test (`summary["heap_fallback"]`) when it ran.
 *
 * Reads the store, which fills from the live `done` event and from a reloaded
 * task's `run_summary` alike. Self-hides when the summary carried none of the
 * fields (heap-block methods, older servers).
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import type { HeapFallback } from "@/api/pipeline";
import { HEAP_POLICIES } from "@/api/types";
import { usePipelineStore } from "@/stores/pipeline-store";
import { formatBytes } from "@/utils/format-bytes";

const KNOWN_SOURCES = ["explicit", "auto_floor0", "default"];

type TFunction = ReturnType<typeof useTranslation>["t"];

/** A policy name in the UI language; an unknown policy keeps its raw name. */
function policyLabel(t: TFunction, policy: string): string {
  return (HEAP_POLICIES as readonly string[]).includes(policy)
    ? t(`heap:candidates.policy.${policy}`)
    : policy;
}

/** "Heap policy: User data only (automatic, variance floor 0)". */
function policyLine(t: TFunction, policy: string | null, source: string | null): string {
  const label = policy ? policyLabel(t, policy) : t("run.heapPolicy.unknown");
  if (!source) return t("run.heapPolicy.line", { policy: label });
  const sourceLabel = KNOWN_SOURCES.includes(source) ? t(`run.heapPolicy.sources.${source}`) : source;
  return t("run.heapPolicy.lineWithSource", { policy: label, source: sourceLabel });
}

/** "Fallback re-tested 12 candidates (4.0 KiB) … and added 1 key." */
function fallbackLine(t: TFunction, fallback: HeapFallback): string {
  return t("run.heapPolicy.fallback", {
    retested: t("run.heapPolicy.fallbackRetested", {
      count: fallback.candidates,
      bytes: formatBytes(fallback.bytes),
    }),
    added: t("run.heapPolicy.fallbackKeysAdded", { count: fallback.keys_added }),
  });
}

function truncatedLine(t: TFunction, budget: number | null): string {
  return budget != null
    ? t("run.heapPolicy.fallbackTruncatedBudget", { count: budget })
    : t("run.heapPolicy.fallbackTruncated");
}

export function HeapPolicySummary(): JSX.Element | null {
  const { t } = useTranslation(["pipeline", "heap"]);
  const outcome = usePipelineStore((s) => s.heapPolicyOutcome);
  if (!outcome) return null;

  const policy = outcome.heap_policy_effective ?? null;
  const source = outcome.heap_policy_source ?? null;
  const fallback = outcome.heap_fallback?.ran ? outcome.heap_fallback : null;
  if (!policy && !fallback) return null;

  return (
    <div className="md-panel rounded-lg p-3 space-y-1 text-xs" data-testid="pipeline-heap-policy-summary"
      data-policy={policy ?? ""} data-policy-source={source ?? ""}>
      <p className="md-text-secondary" data-testid="pipeline-heap-policy-line">
        {policyLine(t, policy, source)}
      </p>
      {fallback && (
        <p className="md-text-secondary" data-testid="pipeline-heap-fallback"
          data-keys-added={fallback.keys_added} data-truncated={fallback.truncated ? "true" : "false"}>
          {fallbackLine(t, fallback)}
          {fallback.truncated && (
            <span className="md-text-warning" data-testid="pipeline-heap-fallback-truncated">
              {" "}{truncatedLine(t, fallback.budget)}
            </span>
          )}
        </p>
      )}
    </div>
  );
}
