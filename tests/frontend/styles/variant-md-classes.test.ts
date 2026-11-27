/**
 * Regression guard: no Tailwind variant on a project `md-*` class unless that
 * class is declared with `@utility`.
 *
 * Tailwind v4 only applies a variant (`hover:`, `aria-pressed:`,
 * `aria-expanded:`, ...) to utilities it generates itself or to names declared
 * with `@utility`. The `md-*` helpers in frontend/src/styles/globals.css are
 * PLAIN CSS classes, and some names that were used with variants
 * (`md-bg-hover`, `md-bg-selected`, `md-text-primary`) were never classes at
 * all -- only CSS variables. Either way `aria-pressed:md-bg-hover` compiles to
 * NOTHING: no error, no warning, and a toggle button that never shows it is
 * pressed. 32 such usages shipped before this guard existed.
 *
 * The working spelling is an arbitrary value on the same variable, e.g.
 * `aria-pressed:bg-[var(--md-bg-hover)]`. Note the companion trap: the plain
 * `md-*` classes are UNLAYERED, so they beat every utility in Tailwind's
 * `@layer utilities` regardless of specificity. Where the element also carries
 * an `md-*` class that sets the same property (`md-text-muted`, `md-panel`,
 * `md-bg-secondary`, ...), the variant utility needs Tailwind's important
 * modifier (`hover:text-[var(--md-text-primary)]!`) to win.
 */
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const FRONTEND_SRC = resolve(__dirname, "../../../frontend/src");
const STYLES_DIR = resolve(FRONTEND_SRC, "styles");

/** `<variant>:md-<name>`, incl. bracketed variants (`aria-[sort=asc]:`) and a legacy `!`. */
const VARIANT_MD_CLASS = /([a-z-]+(?:\[[^\]]*\])?):!?(md-[a-z0-9-]+)/g;
const UTILITY_DECLARATION = /@utility\s+(md-[a-z0-9-]+)/g;

/** Every `md-*` name declared with `@utility` in `css`. */
function declaredMdUtilities(css: string): Set<string> {
  return new Set(Array.from(css.matchAll(UTILITY_DECLARATION), (m) => m[1]));
}

/** `"<file>:<line>: <variant>:<md-name>"` for each variant usage of an undeclared `md-*` name. */
function findVariantMdOffenders(file: string, source: string, declared: Set<string>): string[] {
  return source.split("\n").flatMap((line, index) =>
    Array.from(line.matchAll(VARIANT_MD_CLASS))
      .filter((m) => !declared.has(m[2]))
      .map((m) => `${file}:${index + 1}: ${m[1]}:${m[2]}`),
  );
}

function filesUnder(dir: string, pattern: RegExp): string[] {
  return readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((name) => pattern.test(name));
}

describe("findVariantMdOffenders", () => {
  it("flags a variant on an md-* name that is not an @utility, and lists each offender", () => {
    const source = [
      'const a = "px-2 hover:md-bg-hover aria-pressed:bg-[var(--md-bg-selected)]";',
      'const b = "aria-[sort=asc]:md-text-primary md-text-muted dark:hover:!md-bg-accent";',
    ].join("\n");
    expect(findVariantMdOffenders("x.tsx", source, new Set())).toEqual([
      "x.tsx:1: hover:md-bg-hover",
      "x.tsx:2: aria-[sort=asc]:md-text-primary",
      "x.tsx:2: hover:md-bg-accent",
    ]);
  });

  it("accepts a variant on a name declared with @utility, but not on a plain class", () => {
    const declared = declaredMdUtilities("@utility md-bg-hover { background: var(--md-bg-hover); }\n.md-plain { color: red; }");
    expect([...declared]).toEqual(["md-bg-hover"]);
    expect(findVariantMdOffenders("y.tsx", "hover:md-bg-hover hover:md-plain", declared)).toEqual(["y.tsx:1: hover:md-plain"]);
  });
});

describe("frontend/src variant usages of md-* classes", () => {
  it("only put variants on md-* names declared with @utility", () => {
    const declared = new Set(
      filesUnder(STYLES_DIR, /\.css$/).flatMap((name) => [...declaredMdUtilities(readFileSync(resolve(STYLES_DIR, name), "utf8"))]),
    );
    const sources = filesUnder(FRONTEND_SRC, /\.tsx?$/);
    // A scan that silently reads nothing would pass; there are ~500 sources.
    expect(sources.length).toBeGreaterThan(300);
    const offenders = sources.flatMap((name) =>
      findVariantMdOffenders(name, readFileSync(resolve(FRONTEND_SRC, name), "utf8"), declared),
    );
    expect(offenders).toEqual([]);
  });
});
