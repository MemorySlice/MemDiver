import type { SiblingGroup, SiblingMember } from "@/api/image-siblings";

const BUILD_ID_SHORT_LENGTH = 8;

/** The first hex digits of an ELF build-id, enough to tell binaries apart; `null` when unknown. */
export const shortBuildId = (buildId: string | null | undefined): string | null =>
  buildId ? buildId.slice(0, BUILD_ID_SHORT_LENGTH) : null;

/** Private share of a member's resident set, rounded for display; `null` when not accounted. */
export const privatePct = (member: SiblingMember): number | null =>
  member.accounting ? Math.round(member.accounting.private_pct) : null;

/** Members the differential and the workspace can use (the listener is listed, not analysed). */
export const analysedMembers = (group: SiblingGroup): SiblingMember[] =>
  group.members.filter((m) => m.analysed);

/** A group needs at least two analysed members to stand in for N captures. */
export const canDiff = (group: SiblingGroup): boolean => group.analysis_pids.length >= 2;

/** Per-member `.mdview` paths of a group that were written by the siblings job. */
export const memberViewPaths = (group: SiblingGroup): string[] =>
  analysedMembers(group).flatMap((m) => (m.view_path ? [m.view_path] : []));
