/**
 * Drift guard: the RAM-map UI renders only translated text.
 *
 * A missing key never throws: i18next renders the raw key, so a typo or a key
 * dropped from en/image.json ships silently. This parses the RAM-map component
 * sources with the TypeScript compiler and asserts that
 *
 *   1. every key they name exists in the en namespace -- both literal t("...")
 *      arguments and the module-level key maps (WALK_NOTE_KEYS, STATE_LABEL_KEYS,
 *      ...) whose values are resolved with t() at render time;
 *   2. every `ramMap.*` entry in en/image.json is still referenced (no dead copy);
 *   3. no user-facing English is left hard-coded in JSX: no JSX text with
 *      letters, no letter-bearing string literal rendered as a child, and none in
 *      a text attribute (aria-label, title, placeholder, ...).
 */
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const FRONTEND = resolve(__dirname, "../../../frontend/src");
const IMAGE_COMPONENTS = resolve(FRONTEND, "components/image");
const EN = resolve(FRONTEND, "i18n/locales/en");
const NAMESPACE = "image";
const KEY_PREFIX = "ramMap.";

/** Every RamMap*.tsx component -- discovered, so a new one is guarded automatically. */
const RAM_MAP_FILES = readdirSync(IMAGE_COMPONENTS).filter((name) => /^RamMap.*\.tsx$/.test(name)).sort();
/** Files that also name ramMap.* keys but whose other strings are out of scope here. */
const ENTRY_POINT_FILES = ["ImagePanel.tsx"];

/** Attributes whose value is read or announced to the user. */
const TEXT_ATTRIBUTES = new Set([
  "aria-label", "aria-description", "aria-placeholder", "alt", "label", "placeholder", "title",
]);
const PASS_THROUGH_OPERATORS = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken,
]);

type Json = { [key: string]: Json | string };

function parse(fileName: string, text: string): ts.SourceFile {
  return ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
}

function source(fileName: string): ts.SourceFile {
  return parse(fileName, readFileSync(resolve(IMAGE_COMPONENTS, fileName), "utf8"));
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  node.forEachChild((child) => walk(child, visit));
}

function locate(file: ts.SourceFile, node: ts.Node): string {
  const { line } = file.getLineAndCharacterOfPosition(node.getStart(file));
  return `${file.fileName}:${line + 1}`;
}

// --- key references -------------------------------------------------------

function isTranslateCall(node: ts.Node): node is ts.CallExpression {
  return ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "t";
}

/** Literal keys passed to t(), plus every "ramMap.*" literal (the key maps). */
function referencedKeys(file: ts.SourceFile): { keys: string[]; dynamic: string[] } {
  const keys: string[] = [];
  const dynamic: string[] = [];
  walk(file, (node) => {
    if (isTranslateCall(node) && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0])) {
      keys.push(node.arguments[0].text);
    } else if (ts.isStringLiteralLike(node) && node.text.startsWith(KEY_PREFIX)) {
      keys.push(node.text);
    } else if (ts.isTemplateExpression(node) && node.head.text.startsWith(KEY_PREFIX)) {
      dynamic.push(locate(file, node));
    }
  });
  return { keys: [...new Set(keys)], dynamic };
}

const namespaces = new Map<string, Json>();
function namespace(name: string): Json {
  if (!namespaces.has(name)) {
    namespaces.set(name, JSON.parse(readFileSync(resolve(EN, `${name}.json`), "utf8")) as Json);
  }
  return namespaces.get(name) as Json;
}

function isLeaf(name: string, dotted: string): boolean {
  let node: Json | string = namespace(name);
  for (const part of dotted.split(".")) {
    if (typeof node !== "object" || !(part in node)) return false;
    node = node[part];
  }
  return typeof node === "string";
}

/** A key resolves when it is a plain leaf or has both English plural forms. */
function resolves(reference: string): boolean {
  const [name, key] = reference.includes(":") ? reference.split(":", 2) : [NAMESPACE, reference];
  return isLeaf(name, key) || (isLeaf(name, `${key}_one`) && isLeaf(name, `${key}_other`));
}

function leafKeys(node: Json, prefix: string): string[] {
  return Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [`${prefix}${key}`] : leafKeys(value, `${prefix}${key}.`));
}

// --- hard-coded text -------------------------------------------------------

/** True when text still carries words once hex tokens such as 0x1000 or 0x… are removed. */
function hasWords(text: string): boolean {
  return /\p{L}/u.test(text.replace(/\b0x[0-9a-f…]*/gi, ""));
}

function literalText(node: ts.Node): string | undefined {
  if (ts.isStringLiteralLike(node)) return node.text;
  if (ts.isTemplateExpression(node)) {
    return [node.head.text, ...node.templateSpans.map((span) => span.literal.text)].join(" ");
  }
  return undefined;
}

function isTextAttribute(attribute: ts.JsxAttribute, file: ts.SourceFile): boolean {
  return TEXT_ATTRIBUTES.has(attribute.name.getText(file));
}

/** True when a literal's value ends up on screen: a JSX child, or a text attribute. */
function isRendered(literal: ts.Node, file: ts.SourceFile): boolean {
  let current = literal;
  for (let parent = current.parent; parent; current = parent, parent = parent.parent) {
    if (ts.isParenthesizedExpression(parent)) continue;
    if (ts.isConditionalExpression(parent) && parent.condition !== current) continue;
    if (ts.isBinaryExpression(parent) && PASS_THROUGH_OPERATORS.has(parent.operatorToken.kind)) continue;
    if (ts.isJsxAttribute(parent)) return isTextAttribute(parent, file);
    if (ts.isJsxExpression(parent)) {
      return ts.isJsxAttribute(parent.parent) ? isTextAttribute(parent.parent, file) : true;
    }
    return false;
  }
  return false;
}

/** "<file>:<line>: <text>" for every piece of hard-coded user-facing text. */
function hardCodedText(file: ts.SourceFile): string[] {
  const found: string[] = [];
  walk(file, (node) => {
    const text = ts.isJsxText(node) ? node.text : literalText(node);
    if (text === undefined || !hasWords(text)) return;
    if (ts.isJsxText(node) || isRendered(node, file)) found.push(`${locate(file, node)}: ${text.trim()}`);
  });
  return found;
}

// --- tests -----------------------------------------------------------------

describe("RAM-map i18n", () => {
  it("covers every RamMap component", () => {
    expect(RAM_MAP_FILES).toEqual(expect.arrayContaining([
      "RamMap.tsx", "RamMapAnnotations.tsx", "RamMapBookmarks.tsx", "RamMapCompare.tsx",
      "RamMapFindingTrack.tsx", "RamMapKeyFindings.tsx", "RamMapPageEvidence.tsx", "RamMapRelationships.tsx",
    ]));
  });

  it.each(RAM_MAP_FILES)("%s translates through the image namespace", (fileName) => {
    const text = readFileSync(resolve(IMAGE_COMPONENTS, fileName), "utf8");
    expect(text).toContain(`useTranslation("${NAMESPACE}")`);
    expect(referencedKeys(source(fileName)).keys.length).toBeGreaterThan(0);
  });

  it("every referenced key exists in en, and no key is built dynamically", () => {
    const components = RAM_MAP_FILES.map((fileName) => referencedKeys(source(fileName)));
    const entryPoints = ENTRY_POINT_FILES.map((fileName) => referencedKeys(source(fileName)));
    const keys = [...new Set([
      ...components.flatMap((ref) => ref.keys),
      ...entryPoints.flatMap((ref) => ref.keys).filter((key) => key.startsWith(KEY_PREFIX)),
    ])];
    expect(keys.length, "a blind probe would pass vacuously").toBeGreaterThan(100);
    expect([...components, ...entryPoints].flatMap((ref) => ref.dynamic), "template-literal keys cannot be checked")
      .toEqual([]);
    expect(keys.filter((key) => !resolves(key)), "missing en key").toEqual([]);
  });

  it("every ramMap.* string in en/image.json is used", () => {
    const used = new Set([...RAM_MAP_FILES, ...ENTRY_POINT_FILES].flatMap((fileName) =>
      referencedKeys(source(fileName)).keys));
    const defined = [...new Set(leafKeys(namespace(NAMESPACE).ramMap as Json, KEY_PREFIX)
      .map((key) => key.replace(/_(one|other)$/, "")))];
    expect(defined.filter((key) => !used.has(key)), "unused en key").toEqual([]);
  });

  it.each(RAM_MAP_FILES)("%s has no hard-coded user-facing text", (fileName) => {
    expect(hardCodedText(source(fileName))).toEqual([]);
  });

  it("the hard-coded text scan detects every rendered form", () => {
    const sample = parse("sample.tsx", `
      const view = <p title="Tooltip" placeholder="0x1000" className="px-2">
        Body text {flag && "Conditional"} {flag ? t("ok") : "Fallback"} {\`Template \${n}\`}
        <button aria-label={\`Open \${pid}\`} onClick={() => go("not rendered")}>●</button>
      </p>;`);
    expect(hardCodedText(sample).map((hit) => hit.replace(/^sample\.tsx:\d+: /, ""))).toEqual([
      "Tooltip", "Body text", "Conditional", "Fallback", "Template", "Open",
    ]);
  });
});
