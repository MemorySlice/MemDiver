import { describe, expect, it } from "vitest";

import {
  caseDirOfView, imageGroupDiscoverArgs, pidArgsOf, processPluginFor, processesOfPslist, siblingGroupsOf,
  supportsSiblingDiscovery,
} from "@/components/image/image-only";

describe("processPluginFor / supportsSiblingDiscovery", () => {
  it("picks the OS's pslist and allows discovery on Windows and Linux images only", () => {
    expect(processPluginFor("windows")).toBe("windows.pslist.PsList");
    expect(processPluginFor("mac")).toBe("mac.pslist.PsList");
    expect(processPluginFor(null)).toBe("");
    expect(processPluginFor("plan9")).toBe("");
    expect([supportsSiblingDiscovery("windows"), supportsSiblingDiscovery("linux"), supportsSiblingDiscovery("mac")])
      .toEqual([true, true, false]);
  });

  it("reads the COMM column of a Linux / macOS pslist", () => {
    expect(processesOfPslist([{ PID: 7, PPID: 1, COMM: "sshd" }])).toEqual([{ pid: 7, ppid: 1, name: "sshd" }]);
  });
});

const ROWS = [
  { PID: 9212, PPID: 4436, ImageFileName: "ssh.exe" },
  { PID: 4, PPID: 0, ImageFileName: "System" },
  { PID: 796, PPID: 7088, ImageFileName: "ssh.exe" },
  { PID: "680", PPID: "640", ImageFileName: "sshd.exe" },
  { PID: null, ImageFileName: "broken" },
];

describe("processesOfPslist", () => {
  it("reads PID / PPID / ImageFileName, skips rows without a pid, sorts by pid", () => {
    expect(processesOfPslist(ROWS)).toEqual([
      { pid: 4, ppid: 0, name: "System" }, { pid: 680, ppid: 640, name: "sshd.exe" },
      { pid: 796, ppid: 7088, name: "ssh.exe" }, { pid: 9212, ppid: 4436, name: "ssh.exe" },
    ]);
  });
});

describe("siblingGroupsOf", () => {
  it("groups two or more processes of one name, largest first", () => {
    const processes = processesOfPslist([...ROWS, { PID: 681, PPID: 640, ImageFileName: "sshd.exe" },
      { PID: 5996, PPID: 1, ImageFileName: "ssh.exe" }]);
    expect(siblingGroupsOf(processes)).toEqual([
      { name: "ssh.exe", pids: [796, 5996, 9212] }, { name: "sshd.exe", pids: [680, 681] },
    ]);
  });

  it("has no group when every name is unique", () => {
    expect(siblingGroupsOf(processesOfPslist(ROWS.slice(0, 2)))).toEqual([]);
  });
});

describe("caseDirOfView", () => {
  it("is the case of a view written to <case>/views/", () => {
    expect(caseDirOfView("/home/u/.memdiver/cases/win/views/win10.image.isf-1.mdview")).toBe("/home/u/.memdiver/cases/win");
  });

  it("is empty for a view written elsewhere", () => {
    expect(caseDirOfView("/tmp/win10.image.mdview")).toBe("");
    expect(caseDirOfView("")).toBe("");
  });
});

describe("imageGroupDiscoverArgs", () => {
  const base = { imagePath: "/w.raw", isf: "/k.json.xz", group: { name: "ssh.exe", pids: [796, 5996] }, caseDir: "/c" };

  it("synthesizes into the case and holds out the chosen pid", () => {
    expect(imageGroupDiscoverArgs({ ...base, synthesize: true, synthName: " mine ", holdOut: 5996 })).toEqual({
      image_path: "/w.raw", isf: "/k.json.xz", comm: "ssh.exe", pids: [796, 5996], case_dir: "/c",
      synthesize: true, synth_name: "mine", hold_out: 5996, synth_options: { case_dir: "/c" },
    });
  });

  it("is plain discovery without synthesis, and leaves server defaults unset", () => {
    expect(imageGroupDiscoverArgs({ ...base, caseDir: "", isf: "", synthesize: false, synthName: "x", holdOut: 1 })).toEqual({
      image_path: "/w.raw", isf: undefined, comm: "ssh.exe", pids: [796, 5996], case_dir: undefined,
    });
    expect(imageGroupDiscoverArgs({ ...base, synthesize: true, synthName: "", holdOut: null })).toEqual({
      image_path: "/w.raw", isf: "/k.json.xz", comm: "ssh.exe", pids: [796, 5996], case_dir: "/c",
      synthesize: true, synth_options: { case_dir: "/c" },
    });
  });
});

describe("pidArgsOf", () => {
  it("scopes a plugin that declares a pid argument", () => {
    expect(pidArgsOf("pid", 5996)).toBe("--pid 5996");
    expect(pidArgsOf(undefined, 5996)).toBe("");
    expect(pidArgsOf("pid", null)).toBe("");
  });
});
