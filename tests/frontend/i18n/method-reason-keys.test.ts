/**
 * Drift guard: every en method reason sentence renders from its code.
 *
 * `methodReasonText` looks a code up at `pipeline:run.method.reasons.<code
 * minus "method.">`, takes the params it needs from the sentence's own
 * placeholders and falls back to the backend's English sentence otherwise --
 * so a broken sentence never fails on its own. The code list and the params
 * each code sends are pinned against the backend by
 * `tests/test_method_reason_labels.py`.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import i18n from "@/i18n";

import { methodReasonText, sentenceParams } from "@/components/pipeline/run/method-reason-text";

const EN_PIPELINE = resolve(__dirname, "../../../frontend/src/i18n/locales/en/pipeline.json");

type Json = { [key: string]: Json | string };

const en = JSON.parse(readFileSync(EN_PIPELINE, "utf8")) as Json;
const sentences = ((en.run as Json).method as Json).reasons as Record<string, string>;
const t = i18n.getFixedT("en", "pipeline");

describe("method reason i18n", () => {
  it("has sentences", () => {
    expect(Object.keys(sentences).length).toBeGreaterThan(0);
  });

  it.each(Object.entries(sentences))("method.%s renders from its params", (key, sentence) => {
    const params = Object.fromEntries(sentenceParams(sentence).map((name) => [name, `<${name}>`]));
    const text = methodReasonText({ code: `method.${key}`, params, fallback: "FALLBACK" }, t);
    expect(text).not.toBe("FALLBACK");
    expect(text).not.toMatch(/\{\{/);
    for (const name of Object.keys(params)) expect(text).toContain(`<${name}>`);
  });

  it("reads a sentence's params from its placeholders", () => {
    expect(sentenceParams("{{dump}} is encrypted ({{tag_status}})")).toEqual(["dump", "tag_status"]);
    expect(sentenceParams("You chose this method.")).toEqual([]);
  });
});
