import { describe, expect, it } from "vitest";

import { SYNTH_NAME_PATTERN } from "@/api/vol3-discover";
import { defaultSiblingSynthName, siblingDiscoverArgs } from "@/components/image/sibling-synthesis";

const BASE = { imagePath: "/img.lime", pids: [11, 12, 13], isf: "/k.json", caseDir: " /cases/c1 " };

describe("siblingDiscoverArgs", () => {
  it("is plain discovery without a synthesis name", () => {
    expect(siblingDiscoverArgs({ ...BASE, synthName: null })).toEqual({
      image_path: "/img.lime", pids: [11, 12, 13], isf: "/k.json", case_dir: "/cases/c1",
    });
  });

  it("asks for one plugin stored in the case with a name", () => {
    expect(siblingDiscoverArgs({ ...BASE, synthName: " memdiver_sshd_keys " })).toEqual({
      image_path: "/img.lime", pids: [11, 12, 13], isf: "/k.json", case_dir: "/cases/c1",
      synthesize: true, synth_name: "memdiver_sshd_keys", synth_options: { case_dir: "/cases/c1" },
    });
  });

  it("keeps the server's default name and a temp dir without a name or case", () => {
    expect(siblingDiscoverArgs({ ...BASE, isf: "", caseDir: "", synthName: "" })).toEqual({
      image_path: "/img.lime", pids: [11, 12, 13], isf: undefined, case_dir: undefined, synthesize: true,
    });
  });
});

describe("defaultSiblingSynthName", () => {
  it.each([
    ["sshd", "memdiver_sshd_keys"],
    ["sshd: user@pts/0", "memdiver_sshd_user_pts_0_keys"],
    [undefined, "memdiver_siblings_keys"],
    ["x".repeat(80), `memdiver_${"x".repeat(55)}`],
  ])("names %s as %s, a name the backend accepts", (comm, name) => {
    expect(defaultSiblingSynthName(comm)).toBe(name);
    expect(SYNTH_NAME_PATTERN.test(defaultSiblingSynthName(comm))).toBe(true);
  });
});
