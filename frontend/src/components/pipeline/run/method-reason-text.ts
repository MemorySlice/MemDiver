/**
 * The localized sentence of a run's method reason (`method_reason_code` +
 * `method_reason_params`, app/pipeline_method.py), or the backend's English
 * `method_reason` when the code has no sentence (a newer server) or a param
 * its sentence names is missing.
 *
 * The sentence's own `{{param}}` placeholders say which params it needs, so
 * no list of codes or params is mirrored here.
 *
 * Shared by the run's MethodSummary and the pre-run MethodSuggestionNotice.
 */

import type { TFunction } from "i18next";

const CODE_PREFIX = "method.";
const PLACEHOLDER = /\{\{(\w+)\}\}/g;

export interface MethodReason {
  code?: string | null;
  params?: Record<string, unknown> | null;
  /** The backend's English sentence. */
  fallback?: string | null;
}

/** The i18n key (namespace `pipeline`) of a reason code. */
export function methodReasonKey(code: string): string {
  return `run.method.reasons.${code.slice(CODE_PREFIX.length)}`;
}

/** The params a sentence names, in order of appearance. */
export function sentenceParams(sentence: string): string[] {
  return [...sentence.matchAll(PLACEHOLDER)].map((match) => match[1]);
}

/** The uninterpolated sentence of *code*, `null` when the locale has none. */
function reasonSentence(code: string, t: TFunction): string | null {
  if (!code.startsWith(CODE_PREFIX)) return null;
  const sentence = t(methodReasonKey(code), { ns: "pipeline", skipInterpolation: true, defaultValue: "" });
  return typeof sentence === "string" && sentence ? sentence : null;
}

function paramText(name: string, value: unknown, t: TFunction): string {
  if (Array.isArray(value)) return value.map(String).join(name === "heap_kinds" ? " + " : ", ");
  if (value === null && name === "detected") return t("run.method.unknownAllocator", { ns: "pipeline" });
  return String(value);
}

export function methodReasonText(reason: MethodReason, t: TFunction): string | null {
  const fallback = reason.fallback || null;
  if (reason.code === "method.encrypted" && typeof reason.params?.backend_hint === "string") {
    return fallback ?? reason.params.backend_hint;
  }
  const sentence = reason.code ? reasonSentence(reason.code, t) : null;
  if (!reason.code || sentence === null) return fallback;
  const params = reason.params ?? {};
  const needed = sentenceParams(sentence);
  if (!needed.every((name) => name in params)) return fallback;
  const values = Object.fromEntries(needed.map((name) => [name, paramText(name, params[name], t)]));
  return t(methodReasonKey(reason.code), { ns: "pipeline", ...values });
}
