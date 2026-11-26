/**
 * Fetch bundled documentation from `GET /api/docs/{doc_path}`.
 * The response contains the Markdown source in a JSON field. A missing
 * page can include a link to the published documentation in the 404 detail.
 */

import { ApiError, request } from "./client";

/** Where the same markdown is published as HTML. Mirrors `PUBLISHED_DOCS_URL`. */
export const PUBLISHED_DOCS_URL = "https://memoryslice.github.io/MemDiver/";

export interface DocPage {
  /** The `docs/`-relative path that was requested, echoed back. */
  path: string;
  /** Markdown source returned by the server. */
  content: string;
}

/** Fetch one `docs/`-relative markdown page, e.g. `visualizations/consensus.md`. */
export const getDoc = (docPath: string) =>
  request<DocPage>(
    `/api/docs/${docPath.split("/").map(encodeURIComponent).join("/")}`,
  );

/**
 * The published-docs URL a `docs/`-relative `.md` path maps to (`.md` ->
 * `.html`). Mirrors `_published_url_for` in the router so the panel can offer a
 * working link even when the request never reached the backend at all.
 */
export function publishedDocUrl(docPath: string): string {
  const asHtml = docPath.endsWith(".md")
    ? `${docPath.slice(0, -".md".length)}.html`
    : docPath;
  return PUBLISHED_DOCS_URL + asHtml.replace(/^\/+/, "");
}

/**
 * Read the published URL from the error response. Use the URL derived
 * from the requested path if the response lacks a link to the published
 * documentation site or the request fails before receiving a response.
 */
export function fallbackDocUrl(docPath: string, error: unknown): string {
  if (error instanceof ApiError) {
    try {
      const detail = (JSON.parse(error.message) as { detail?: unknown }).detail;
      if (detail && typeof detail === "object" && "docs_url" in detail) {
        const url = (detail as { docs_url?: unknown }).docs_url;
        if (typeof url === "string" && url.startsWith(PUBLISHED_DOCS_URL)) {
          return url;
        }
      }
    } catch {
      // Not JSON (a proxy error page, an empty body) — use the local mapping.
    }
  }
  return publishedDocUrl(docPath);
}
