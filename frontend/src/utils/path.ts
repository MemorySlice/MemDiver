/**
 * One spelling for a filesystem path, so two spellings of the same file
 * compare equal: `/dumps//a.msl`, `/dumps/./a.msl` and `/dumps/a.msl/` all
 * become `/dumps/a.msl`.
 *
 * Purely lexical. It collapses duplicate slashes and drops `.` segments and a
 * trailing slash, and nothing else: `..` is kept, because after a symlink the
 * lexical parent is not the real one, and the filesystem is never consulted.
 * `browser-store.normalizePath` is the narrower trailing-slash-only rule the
 * file browser keys its favourites by; this one is for comparing dump paths.
 */
export function normalizeFilePath(path: string): string {
  if (!path) return path;
  const segments = path.split("/").filter((segment) => segment !== "" && segment !== ".");
  const joined = segments.join("/");
  if (path.startsWith("/")) return `/${joined}`;
  return joined || ".";
}

/**
 * Whether `a` and `b` name the same file once spelling differences are removed.
 * A missing path names no file, so it is never the same as anything.
 */
export function sameFilePath(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  return normalizeFilePath(a) === normalizeFilePath(b);
}

/**
 * The file name of a path: its last non-empty segment, for display and for
 * naming a dump. Both separators count, so a Windows `C:\dumps\a.msl` is `a.msl`
 * too, and a trailing slash does not turn the name into `""`. A path with no
 * segment at all (`""`, `/`) is returned as given, so a label is never blank.
 */
export function baseName(path: string): string {
  const segments = path.split(/[\\/]/).filter((segment) => segment !== "");
  return segments.length > 0 ? segments[segments.length - 1] : path;
}
