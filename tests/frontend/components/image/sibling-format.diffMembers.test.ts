import { describe, expect, it } from "vitest";

import type { SiblingGroup } from "@/api/image-siblings";
import { canCompareMembers, diffMemberPids } from "@/components/image/sibling-format";

const member = (pid: number, role: string, analysed = true) => ({
  pid, ppid: 1, comm: "sshd", exe_path: "/usr/sbin/sshd", build_id: "ab", role, analysed,
  view_path: `/case/p${pid}.mdview`, accounting: null,
});
const group = (members: ReturnType<typeof member>[]): SiblingGroup => ({
  identity_kind: "build_id", identity: "ab", family_root: 1, shape: "mixed",
  analysis_pids: members.filter((m) => m.analysed).map((m) => m.pid), members,
});

describe("diffMemberPids", () => {
  it("drops the listener and the intermediates (OpenSSH monitors), as the backend default does", () => {
    const sshd = group([member(1, "listener", false), member(10, "intermediate"), member(11, "child"),
      member(20, "intermediate"), member(21, "child")]);
    expect(diffMemberPids(sshd)).toEqual([11, 21]);
  });

  it("keeps standalone members", () => {
    expect(diffMemberPids(group([member(5, "standalone"), member(6, "standalone")]))).toEqual([5, 6]);
  });

  it("compares every member of a Windows group (role member)", () => {
    expect(diffMemberPids(group([member(5, "member"), member(6, "member")]))).toEqual([5, 6]);
  });

  it("never falls back to the intermediates: too few sessions cannot be compared", () => {
    const shallow = group([member(10, "intermediate"), member(11, "child"), member(12, "intermediate")]);
    expect(diffMemberPids(shallow)).toEqual([11]);
    expect(canCompareMembers(shallow)).toBe(false);
    expect(canCompareMembers(group([member(11, "child"), member(21, "child")]))).toBe(true);
  });
});
