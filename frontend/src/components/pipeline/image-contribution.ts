import type { CaptureFolderResult } from "@/api/image";
import type { CaptureFolderSession } from "@/api/types";

type Capture = CaptureFolderSession["captures"][number];

export function imagePreflightIssue(
  capture: CaptureFolderResult["captures"][number],
  profile: string | null,
  banner?: string | null,
): Capture["contribution_issue"] {
  if (capture.error) return { kind: "preflight", message: capture.error };
  if (capture.pids.length === 0) return { kind: "target_missing" };
  if (capture.pids.length > 1) return { kind: "target_ambiguous", message: capture.pids.join(", ") };
  if (capture.profile_sha256 !== profile || (capture.banner && banner && capture.banner !== banner)) {
    return { kind: "profile_mismatch" };
  }
  if (!capture.page_availability) return { kind: "coverage_unknown" };
  if (!capture.page_availability.captured) return { kind: "no_pages" };
  return null;
}
