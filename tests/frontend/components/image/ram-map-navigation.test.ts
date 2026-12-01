import { expect, it } from "vitest";
import {
  addressToPfn, pfnToAddress, RAM_MAP_CONTROL_CLASS, RAM_MAP_PAGE_SIZE,
} from "@/components/image/ram-map-navigation";

it("uses 4 KiB page frames", () => {
  expect(RAM_MAP_PAGE_SIZE).toBe(4096n);
});

it("formats a page frame as the hex address of its first byte", () => {
  expect(pfnToAddress(0)).toBe("0x0");
  expect(pfnToAddress(1)).toBe("0x1000");
  expect(pfnToAddress(0x246)).toBe("0x246000");
});

it("keeps addresses above 2^53 exact", () => {
  expect(pfnToAddress(2 ** 52 - 1)).toBe("0xfffffffffffff000");
});

it("finds the page frame holding a byte, from a hex string or a bigint", () => {
  expect(addressToPfn("0x0")).toBe(0);
  expect(addressToPfn("0xfff")).toBe(0);
  expect(addressToPfn("0x1000")).toBe(1);
  expect(addressToPfn("0x4081")).toBe(4);
  expect(addressToPfn(0xffff800000004081n)).toBe(Number(0xffff800000004081n / 4096n));
});

it("round-trips a frame through its address", () => {
  for (const pfn of [0, 7, 123456, 2 ** 40]) expect(addressToPfn(pfnToAddress(pfn))).toBe(pfn);
});

it("exposes the shared bordered-control class", () => {
  expect(RAM_MAP_CONTROL_CLASS).toBe("px-2 py-1 border rounded border-[var(--md-border)]");
});
