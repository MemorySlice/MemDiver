import { describe, expect, it } from "vitest";
import "@/i18n";
import i18n from "@/i18n";

const FINDERS = ["chacha_state", "chacha20_state", "openssh_shielded_key"] as const;

describe("key-finder labels", () => {
  it.each(FINDERS)("%s resolves in keyfinders, wizard and analysis", (name) => {
    for (const key of [`keyfinders:finders.${name}.label`, `keyfinders:finders.${name}.desc`,
      `wizard:algorithms.${name}.label`, `wizard:algorithms.${name}.desc`]) {
      const text = i18n.t(key);
      expect(text, key).not.toBe(key);
      expect(text).not.toMatch(/^(finders|algorithms)\./);
    }
    expect(i18n.t(`analysis:algoLabels.${name}`)).not.toContain("algoLabels");
    expect(i18n.t(`analysis:algoDescriptions.${name}`)).not.toContain("algoDescriptions");
  });

  it("uses the agreed wording", () => {
    expect(i18n.t("keyfinders:finders.chacha_state.label")).toBe("ChaCha20 state");
    expect(i18n.t("keyfinders:finders.openssh_shielded_key.label")).toBe("OpenSSH shielded key");
  });
});
