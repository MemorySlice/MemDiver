import type { SiblingGroup, SiblingMember } from "@/api/image-siblings";

const BUILD_ID_SHORT_LENGTH = 8;

/** Shorten an ELF build ID for display. Return `null` if the ID is unknown. */
export const shortBuildId = (buildId: string | null | undefined): string | null =>
  buildId ? buildId.slice(0, BUILD_ID_SHORT_LENGTH) : null;

/** Private share of a member's resident set, rounded for display; `null` when not accounted. */
export const privatePct = (member: SiblingMember): number | null =>
  member.accounting ? Math.round(member.accounting.private_pct) : null;

/** Members the differential and the workspace can use (the listener is listed, not analysed). */
export const analysedMembers = (group: SiblingGroup): SiblingMember[] =>
  group.members.filter((m) => m.analysed);

/**
 * Roles a differential compares: the backend's `DEFAULT_MEMBER_ROLES` (core/image/sibling_diff.py:38,
 * `child` / `standalone`) plus `member`, the one role of a Windows sibling group
 * (app/windows_sibling_diff.py), whose members are all compared.
 */
const DIFF_MEMBER_ROLES: ReadonlySet<string> = new Set(["child", "standalone", "member"]);
/** Fewest members a differential needs (the backend's `too_few_members`). */
const MIN_DIFF_MEMBERS = 2;

/**
 * Pids the differential and the discovery compare: the analysed members without the listener and the
 * intermediates (OpenSSH privsep monitors hold other memory and drown the sessions' shared layout), as
 * `vol3 discover --comm` and `sibling-diff` choose them.
 */
export function diffMemberPids(group: SiblingGroup): number[] {
  const roles = new Map(group.members.map((m) => [m.pid, m.role]));
  return group.analysis_pids.filter((pid) => DIFF_MEMBER_ROLES.has(roles.get(pid) ?? ""));
}

/** The group has enough comparable members (`diffMemberPids`) for a differential or a discovery. */
export const canCompareMembers = (group: SiblingGroup): boolean => diffMemberPids(group).length >= MIN_DIFF_MEMBERS;

/** A group needs at least two analysed members to stand in for N captures. */
export const canDiff = (group: SiblingGroup): boolean => group.analysis_pids.length >= MIN_DIFF_MEMBERS;

/** Per-member `.mdview` paths of a group that were written by the siblings job. */
export const memberViewPaths = (group: SiblingGroup): string[] =>
  analysedMembers(group).flatMap((m) => (m.view_path ? [m.view_path] : []));
