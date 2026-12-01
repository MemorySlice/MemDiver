/**
 * Structured diagnostics (Python `core.service_result.Diagnostic.to_dict`).
 *
 * Carried by consensus, aligned-window and candidates responses, both at the
 * top level and inside the `alignment` report. Every field that carries them
 * is OPTIONAL on the client: older servers omit it, and "no diagnostics" must
 * read the same as "none reported".
 */
export interface Diagnostic {
  code: string;
  /** The backend's English sentence. UI renders its own localized text. */
  message: string;
  severity: "info" | "warning" | string;
  details?: Record<string, unknown>;
}

/**
 * A region-filtered consensus/alignment mixed dumps classified by mapping
 * names with legacy dumps classified by stored region type only.
 */
export const CLASSIFICATION_BASIS_MIXED = "classification_basis_mixed";

/** `details` of a `classification_basis_mixed` diagnostic. */
export interface ClassificationBasisMixedDetails {
  named_dumps: number[];
  stored_type_dumps: number[];
  total_dumps: number;
  remedy?: string;
}

/**
 * Concatenate diagnostic lists, keeping the FIRST of each code.
 *
 * The same diagnostic is hoisted from `alignment.diagnostics` to the top-level
 * `diagnostics`, so a view reading both must not render it twice.
 */
export function mergeDiagnostics(
  ...lists: ReadonlyArray<unknown>
): Diagnostic[] {
  const seen = new Set<string>();
  const merged: Diagnostic[] = [];
  for (const list of lists) {
    // Tolerate a malformed payload (raw `res.json()` is untyped).
    if (!Array.isArray(list)) continue;
    for (const diagnostic of list as readonly Diagnostic[]) {
      if (!diagnostic || typeof diagnostic.code !== "string") continue;
      if (seen.has(diagnostic.code)) continue;
      seen.add(diagnostic.code);
      merged.push(diagnostic);
    }
  }
  return merged;
}

/** The first diagnostic with `code`, or `undefined`. */
export function findDiagnostic(
  diagnostics: readonly Diagnostic[] | null | undefined,
  code: string,
): Diagnostic | undefined {
  return diagnostics?.find((d) => d.code === code);
}

/**
 * Return warnings whose text differs from every supplied diagnostic message.
 */
export function warningsNotCoveredBy(
  warnings: readonly string[],
  diagnostics: readonly Diagnostic[] | null | undefined,
): string[] {
  const covered = new Set((diagnostics ?? []).map((d) => d.message));
  return warnings.filter((w) => !covered.has(w));
}

function numberList(value: unknown): number[] {
  return Array.isArray(value) ? value.filter((v): v is number => typeof v === "number") : [];
}

/** Read the `details` of a `classification_basis_mixed` diagnostic defensively. */
export function classificationBasisDetails(
  diagnostic: Diagnostic,
): ClassificationBasisMixedDetails {
  const details = diagnostic.details ?? {};
  const named = numberList(details.named_dumps);
  const stored = numberList(details.stored_type_dumps);
  const total =
    typeof details.total_dumps === "number" ? details.total_dumps : named.length + stored.length;
  return {
    named_dumps: named,
    stored_type_dumps: stored,
    total_dumps: total,
    remedy: typeof details.remedy === "string" ? details.remedy : undefined,
  };
}

/**
 * A VA-keyed alignment dropped heap/private memory that does not co-locate
 * across separate processes (Python `core.private_memory_alignment`).
 */
export const PRIVATE_MEMORY_NOT_COMPARABLE = "alignment.private_memory_not_comparable";

/**
 * `details.remedy_code` values of a `PRIVATE_MEMORY_NOT_COMPARABLE` warning that
 * the UI words itself: `heap_method` outside a pipeline run
 * (`core.private_memory_alignment`), the others chosen from a pipeline run's
 * method record (`app.pipeline.private_memory_remedy`).
 */
export const PRIVATE_MEMORY_REMEDY_CODES: readonly string[] = [
  "heap_method", "explicit_positional", "positional_options", "no_heap_method",
];

/** A remedy to render: an i18n key under `diagnostics:` with its params, or server text. */
export type PrivateMemoryRemedy =
  | { key: string; params: Record<string, string> }
  | { text: string };

function remedyParams(value: unknown): Record<string, string> {
  const raw = value && typeof value === "object" ? (value as Record<string, unknown>) : {};
  const params: Record<string, string> = {};
  if (Array.isArray(raw.options)) {
    params.options = raw.options.filter((o): o is string => typeof o === "string").join(", ");
  }
  if (typeof raw.reason === "string") params.reason = raw.reason;
  return params;
}

/**
 * The remedy of a `PRIVATE_MEMORY_NOT_COMPARABLE` warning, keyed by its
 * `details.remedy_code`. An unknown code falls back to the server's
 * `details.remedy`; no code at all (an older server) to the generic advice.
 */
export function privateMemoryRemedy(diagnostic: Pick<Diagnostic, "details">): PrivateMemoryRemedy {
  const details = diagnostic.details ?? {};
  const code = details.remedy_code;
  if (typeof code === "string" && PRIVATE_MEMORY_REMEDY_CODES.includes(code)) {
    return { key: `privateMemoryRemedies.${code}`, params: remedyParams(details.remedy_params) };
  }
  if (typeof code === "string" && typeof details.remedy === "string") return { text: details.remedy };
  return { key: "privateMemoryRemedies.default", params: {} };
}

/** Codes with a dedicated banner of their own; the generic list skips them. */
const CODES_WITH_OWN_BANNER: ReadonlySet<string> = new Set([CLASSIFICATION_BASIS_MIXED]);

/**
 * Warning-severity diagnostics the generic warning list renders.
 *
 * Excludes codes that already have a dedicated banner, so a view mounting
 * both never says the same thing twice.
 */
export function genericWarningDiagnostics(
  diagnostics: readonly Diagnostic[] | null | undefined,
): Diagnostic[] {
  return (diagnostics ?? []).filter(
    (d) => d.severity === "warning" && !CODES_WITH_OWN_BANNER.has(d.code),
  );
}

/**
 * `details.dropped_fraction` (0-1) of a `PRIVATE_MEMORY_NOT_COMPARABLE`
 * diagnostic as a one-decimal percentage, e.g. `0.4237` -> `"42.4"`.
 * `undefined` when the field is missing or not a finite number.
 */
export function privateMemoryDroppedPercent(diagnostic: Pick<Diagnostic, "details">): string | undefined {
  const fraction = diagnostic.details?.dropped_fraction;
  if (typeof fraction !== "number" || !Number.isFinite(fraction)) return undefined;
  return (fraction * 100).toFixed(1);
}

/** Where a diagnostic's localized sentence lives: `diagnostics:codes.<code>`. */
export function diagnosticTextKey(code: string): string {
  return `codes.${code}`;
}
