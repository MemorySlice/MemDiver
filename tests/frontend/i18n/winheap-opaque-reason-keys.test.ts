/**
 * Drift guard: every opaque-area reason of a Windows heap run has a label.
 *
 * `ScudoFunnel` looks a reason up at
 * `pipeline:run.windowsHeapFunnel.opaqueReasons.<reason>` and falls back to a
 * humanised form of the raw name -- so a missing key never fails, it silently
 * shows `Lfh subsegment undecoded`. This pins the backend's reason list
 * (mirrored by `tests/test_winheap_opaque_reason_labels.py` on the Python side)
 * and that no label is dead.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import i18n from "@/i18n";

import { WINHEAP_OPAQUE_REASONS } from "@/components/pipeline/constants";

const EN_PIPELINE = resolve(__dirname, "../../../frontend/src/i18n/locales/en/pipeline.json");

type Json = { [key: string]: Json | string };

const en = JSON.parse(readFileSync(EN_PIPELINE, "utf8")) as Json;
const labels = ((en.run as Json).windowsHeapFunnel as Json).opaqueReasons as Json;

describe("Windows heap opaque-reason i18n", () => {
  it.each(WINHEAP_OPAQUE_REASONS)("%s has an en label", (reason) => {
    const text = i18n.getResource("en", "pipeline", `run.windowsHeapFunnel.opaqueReasons.${reason}`);
    expect(typeof text, `missing en label for ${reason}`).toBe("string");
    expect(text).not.toBe(reason);
  });

  it("every opaqueReasons.* entry names a known reason", () => {
    const known: readonly string[] = WINHEAP_OPAQUE_REASONS;
    expect(Object.keys(labels).filter((key) => !known.includes(key)), "unused en label").toEqual([]);
  });
});
