import { getPathInfo } from "@/api/client";
import { getHuntReferenceLocation, getPipelineRun } from "@/api/pipeline";
import type { HexViewMode } from "@/stores/hex-store";
import { sameFilePath } from "@/utils/path";

export interface FindingLocation {
  path: string;
  view: HexViewMode;
  offset: number;
  length: number;
  verify?: boolean;
  /** ``kind`` marks a heap-method run, whose offset is in dump 1's flat "vas" view. */
  hunt?: { id: string; offset: number; kind?: HeapHuntKind };
}

/** Heap-method hunt kinds; each names the request field that selected the method. */
export type HeapHuntKind = "scudo" | "windows_heap" | "go_heap";
const HEAP_HUNT_KINDS: readonly string[] = ["scudo", "windows_heap", "go_heap"];

interface FindingReference extends FindingLocation {
  version: 1;
  size: number;
  modified?: string;
}

function validRange(offset: unknown, length: unknown): boolean {
  return typeof offset === "number" && typeof length === "number" &&
    Number.isSafeInteger(offset) && offset >= 0 && Number.isSafeInteger(length) &&
    length > 0 && Number.isSafeInteger(offset + length);
}

/** True when the text contains an ASCII control character (U+0000-U+001F). */
function hasControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) < 0x20) return true;
  return false;
}

function parseReference(input: string): FindingReference {
  try {
    if (input.length > 16_384) throw new Error();
    const ref = JSON.parse(input);
    if (ref?.version !== 1 || typeof ref.path !== "string" || !ref.path.trim() ||
      hasControlChar(ref.path) || !["raw", "va", "vas"].includes(ref.view) ||
      !validRange(ref.offset, ref.length) || !Number.isSafeInteger(ref.size) || ref.size < 0 ||
      (ref.modified !== undefined && typeof ref.modified !== "string") ||
      (ref.verify !== undefined && typeof ref.verify !== "boolean") ||
      (ref.hunt !== undefined && (typeof ref.hunt?.id !== "string" || !ref.hunt.id.trim() ||
        !validRange(ref.hunt.offset, ref.length) ||
        (ref.hunt.kind !== undefined && !HEAP_HUNT_KINDS.includes(ref.hunt.kind))))) throw new Error();
    return ref;
  } catch {
    throw new Error("Paste a valid MemDiver finding reference.");
  }
}

async function fileInfo(path: string) {
  const info = await getPathInfo(path);
  if (!info.exists || !info.is_file) throw new Error(`Source file is unavailable: ${path}`);
  return info;
}

/** Copy the selected range and its source file metadata to the clipboard. */
export async function copyFindingReference(location: FindingLocation) {
  if (!validRange(location.offset, location.length)) throw new Error("Select a valid byte range.");
  const info = await fileInfo(location.path);
  const reference: FindingReference = {
    version: 1, ...location, size: info.file_size, modified: info.mtime_ns,
  };
  await navigator.clipboard.writeText(JSON.stringify(reference, null, 2));
}

/** Validate the source file and resolve any saved hunt location before opening the range. */
export async function resolveFindingReference(input: string) {
  const ref = parseReference(input);
  const info = await fileInfo(ref.path);
  if (info.file_size !== ref.size || (ref.modified !== undefined && ref.modified !== info.mtime_ns)) {
    throw new Error(`Source file has changed: ${ref.path}`);
  }
  if (ref.view === "raw" && ref.offset + ref.length > info.file_size) throw new Error("The byte range exceeds the source file.");
  if (!ref.hunt) return { ref };
  if (ref.hunt.kind !== undefined) {
    const run = await getPipelineRun(ref.hunt.id);
    const sources = run.params.source_paths;
    if (!run.params[ref.hunt.kind] || !Array.isArray(sources) || typeof sources[0] !== "string" ||
      !sameFilePath(sources[0], ref.path) || ref.view !== "vas" || ref.offset !== ref.hunt.offset) {
      throw new Error("The saved heap-method run does not match the referenced packed range.");
    }
    return { ref };
  }
  const location = await getHuntReferenceLocation(ref.hunt.id, ref.hunt.offset, ref.length, /\.mdview$/i.test(ref.path) ? ref.path : undefined);
  if (!location || !sameFilePath(location.view_path, ref.path) || location.view_offset !== ref.offset || ref.view !== "va") {
    throw new Error("The saved hunt no longer resolves to the referenced byte range.");
  }
  return { ref, location };
}
