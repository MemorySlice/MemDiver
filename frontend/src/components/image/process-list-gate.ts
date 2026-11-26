import type { ImageViewFactsState } from "@/hooks/useImageViewFacts";

/** What the process section shows for a view. */
export type ProcessListGate = "none" | "wait" | "physical" | "needProfile" | "list";

/**
 * Decide whether to request a process list for the selected view.
 *
 * Kernel and process views need a profile. Reuse a known profile
 * state. When the view facts are unavailable, let the process-list
 * endpoint report whether the view is supported.
 */
export function processListGate(
  viewPath: string, facts: ImageViewFactsState, primed: boolean | undefined,
): ProcessListGate {
  if (!viewPath) return "none";
  const view = facts.status === "ready" ? facts.preview.view ?? null : null;
  if (view?.kind === "physical") return "physical";
  if (primed !== undefined) return primed ? "list" : "needProfile";
  if (facts.status === "loading" || facts.status === "idle") return "wait";
  if (view) return view.has_profile ? "list" : "needProfile";
  return "list";
}
