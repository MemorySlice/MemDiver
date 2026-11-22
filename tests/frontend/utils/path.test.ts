import { describe, expect, it } from "vitest";

import { baseName, normalizeFilePath, sameFilePath } from "@/utils/path";

describe("normalizeFilePath", () => {
  it.each([
    ["/dumps/a.msl", "/dumps/a.msl"],
    ["/dumps/a.msl/", "/dumps/a.msl"],
    ["/dumps//a.msl", "/dumps/a.msl"],
    ["//dumps///a.msl//", "/dumps/a.msl"],
    ["/dumps/./a.msl", "/dumps/a.msl"],
    ["./dumps/a.msl", "dumps/a.msl"],
    ["dumps/./a.msl/", "dumps/a.msl"],
    ["/", "/"],
    ["//", "/"],
    ["/./", "/"],
    [".", "."],
    ["./", "."],
  ])("spells %s as %s", (input, expected) => {
    expect(normalizeFilePath(input)).toBe(expected);
  });

  it("keeps `..` segments, which are not lexically resolvable", () => {
    expect(normalizeFilePath("/dumps/run/../a.msl")).toBe("/dumps/run/../a.msl");
  });

  it("returns an empty path unchanged", () => {
    expect(normalizeFilePath("")).toBe("");
  });
});

describe("sameFilePath", () => {
  it("matches two spellings of the same file", () => {
    expect(sameFilePath("/dumps//./a.msl/", "/dumps/a.msl")).toBe(true);
  });

  it("tells different files apart", () => {
    expect(sameFilePath("/dumps/a.msl", "/dumps/b.msl")).toBe(false);
    expect(sameFilePath("/dumps/a.msl", "dumps/a.msl")).toBe(false);
  });

  it("never matches a missing path", () => {
    expect(sameFilePath(null, null)).toBe(false);
    expect(sameFilePath(undefined, "/dumps/a.msl")).toBe(false);
    expect(sameFilePath("/dumps/a.msl", "")).toBe(false);
  });
});

describe("baseName", () => {
  it.each([
    ["/dumps/a.msl", "a.msl"],
    ["a.msl", "a.msl"],
    ["/dumps/run_1/", "run_1"],
    ["C:\\dumps\\a.msl", "a.msl"],
    ["/dumps\\mixed/a.msl", "a.msl"],
    ["", ""],
    ["/", "/"],
  ])("%s -> %s", (input, expected) => {
    expect(baseName(input)).toBe(expected);
  });
});
