import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

/** The cipher dropdown renders the exported VERIFY_CIPHERS table (B4: CCM-8 was missing). */

const verifyKey = vi.fn();
vi.mock("@/api/client", () => ({
  getVerificationCoverage: vi.fn().mockResolvedValue({ captured: 16, requested: 32 }),
  verifyKey: (...a: unknown[]) => verifyKey(...a),
  exportKeylog: vi.fn(),
  getPageStates: vi.fn(() => new Promise(() => {})),
}));
vi.mock("@/hooks/useActiveDump", () => ({
  useActiveDump: () => ({ path: "/core", name: "planted.core" }),
}));

import { KeyVerificationPanel } from "@/components/verification/KeyVerificationPanel";
import { VERIFY_CIPHERS } from "@/components/verification/verify-ciphers";
import { useHexStore } from "@/stores/hex-store";
import { useVerificationStore } from "@/stores/verification-store";

beforeEach(() => {
  verifyKey.mockReset();
  localStorage.clear();
  useVerificationStore.getState().reset();
  useHexStore.getState().reset();
  useHexStore.getState().setDumpPath("/core", 8320, "raw");
});

describe("KeyVerificationPanel ciphers", () => {
  it("offers every cipher of the table, CCM-8 included, in order", () => {
    render(<KeyVerificationPanel />);
    const options = [...screen.getByTestId("verify-cipher-select").querySelectorAll("option")];
    expect(options.map((o) => o.value)).toEqual([...VERIFY_CIPHERS]);
    expect(options.map((o) => o.value)).toEqual(expect.arrayContaining(["AES-128-CCM-8", "AES-256-CCM-8"]));
    expect(VERIFY_CIPHERS).toHaveLength(7);
  });

  it("sends a chosen CCM-8 cipher to the backend", async () => {
    verifyKey.mockResolvedValue({ verified: true, offset: 0, cipher: "AES-128-CCM-8", key_hex: "00" });
    act(() => useHexStore.getState().setCursor(0));
    render(<KeyVerificationPanel />);
    fireEvent.change(screen.getByTestId("verify-cipher-select"), { target: { value: "AES-128-CCM-8" } });
    fireEvent.change(screen.getByTestId("verify-ciphertext-input"), { target: { value: "00".repeat(16) } });
    fireEvent.click(screen.getByTestId("verify-submit-btn"));
    await waitFor(() => expect(verifyKey).toHaveBeenCalled());
    expect(verifyKey.mock.calls[0][0]).toMatchObject({ cipher: "AES-128-CCM-8" });
  });
});
