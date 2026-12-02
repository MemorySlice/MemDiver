import { describe, expect, it } from "vitest";
import { execRowLocations } from "@/components/vol3/exec-row-location";

describe("subprocess result addresses", () => {
  it("preserves exact, typed Windows and Linux process offsets", () => {
    expect(execRowLocations("windows.pslist.PsList", { PID: 4, "Offset(V)": "0xfffff80101234567" }))
      .toEqual([{ value: 0xfffff80101234567n, space: "kernel_va", pid: 4 }]);
    expect(execRowLocations("linux.psscan.PsScan", { PID: 7, "OFFSET (P)": 12345 }))
      .toEqual([{ value: 12345n, space: "physical", pid: 7 }]);
  });

  it("navigates an explicit process scope only for its matching PID and a nonzero address", () => {
    const row = { Scope: "process:17", PID: 17, Address: "140737488355344" };
    expect(execRowLocations("example.Scanner", row))
      .toEqual([{ value: 140737488355344n, space: "process_va", pid: 17 }]);
    expect(execRowLocations("example.Scanner", { ...row, Scope: undefined })).toEqual([]);
    expect(execRowLocations("example.Scanner", { ...row, PID: 18 })).toEqual([]);
    expect(execRowLocations("example.Scanner", { ...row, Address: 0 })).toEqual([]);
  });
});
