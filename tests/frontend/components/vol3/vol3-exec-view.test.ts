import { describe, expect, it } from "vitest";

import type { Vol3Plugin } from "@/api/vol3";
import {
  buildExecViewRequest, execViewTarget, groupPlugins, isSubprocessPlugin,
} from "@/components/vol3/vol3-exec-view";

const plugin = (over: Partial<Vol3Plugin>): Vol3Plugin => ({ name: "p", description: "", version: "1", ...over });

describe("groupPlugins", () => {
  it("orders Stock, MemDiver, Case and drops empty groups", () => {
    const groups = groupPlugins([
      plugin({ name: "c", source: "case" }), plugin({ name: "s", source: "volatility3" }),
      plugin({ name: "m", source: "memdiver" }),
    ]);
    expect(groups?.map((g) => g.source)).toEqual(["volatility3", "memdiver", "case"]);
    expect(groupPlugins([plugin({ source: "memdiver" })])?.map((g) => g.source)).toEqual(["memdiver"]);
  });

  it("returns null for a plain listing without sources", () => {
    expect(groupPlugins([plugin({}), plugin({ name: "q" })])).toBeNull();
  });
});

describe("execViewTarget", () => {
  const facts = { kernelViewPath: "/k.mdview", processViewPath: "/p.mdview" };

  it("sends the process view to a plugin with a pid argument", () => {
    expect(execViewTarget(plugin({ pid_argument: "pid" }), facts)).toBe("/p.mdview");
  });

  it("sends the kernel view to a plugin without a pid argument", () => {
    expect(execViewTarget(plugin({ pid_argument: null }), facts)).toBe("/k.mdview");
  });

  it("falls back to the kernel view when no process view is open", () => {
    expect(execViewTarget(plugin({ pid_argument: "pid" }), { ...facts, processViewPath: "" })).toBe("/k.mdview");
  });
});

describe("buildExecViewRequest", () => {
  const form = { plugin: "linux.dmcrypt", viewPath: "/k.mdview", args: "--x '1 2'", symbolDirs: " /a \n\n/b ", timeoutS: "900", asJob: true };

  it("splits the args and symbol directories and defaults to a job", () => {
    expect(buildExecViewRequest(form)).toEqual({
      plugin: "linux.dmcrypt", view_path: "/k.mdview", args: ["--x", "1 2"], symbol_dirs: ["/a", "/b"], timeout_s: 900, async: true,
    });
  });

  it("names the case of a case plugin, and no case otherwise", () => {
    expect(buildExecViewRequest({ ...form, caseDir: " cases/c1 " }).case_dir).toBe("cases/c1");
    expect(buildExecViewRequest({ ...form, caseDir: "  " })).not.toHaveProperty("case_dir");
    expect(buildExecViewRequest(form)).not.toHaveProperty("case_dir");
  });

  it("clamps the timeout into 1..900", () => {
    expect(buildExecViewRequest({ ...form, timeoutS: "5000" }).timeout_s).toBe(900);
    expect(buildExecViewRequest({ ...form, timeoutS: "abc" }).timeout_s).toBe(900);
    expect(buildExecViewRequest({ ...form, timeoutS: "20" }).timeout_s).toBe(20);
  });

  it("recognises a subprocess plugin", () => {
    expect(isSubprocessPlugin(plugin({ runner: "subprocess" }))).toBe(true);
    expect(isSubprocessPlugin(plugin({ runner: "inprocess" }))).toBe(false);
    expect(isSubprocessPlugin(undefined)).toBe(false);
  });
});

import { timeoutProblem } from "@/components/vol3/vol3-exec-view";

describe("timeoutProblem", () => {
  it.each([["", "invalid"], ["abc", "invalid"], ["0", "invalid"], ["-5", "invalid"], ["1.5", "invalid"], ["900.5", "invalid"], ["901", "clamped"], ["900", null], ["30", null]])(
    "%j -> %s", (text, expected) => expect(timeoutProblem(text)).toBe(expected));
});
