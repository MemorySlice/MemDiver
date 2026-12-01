/** Time the browser gets to start the download before its object URL is released. */
const REVOKE_DELAY_MS = 1000;

/** Save `text` as `filename` through a temporary object URL and anchor click. */
export function downloadTextFile(
  text: string,
  filename: string,
  mime = "text/plain",
): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), REVOKE_DELAY_MS);
}

export function downloadJsonFile(data: unknown, filename: string): void {
  downloadTextFile(JSON.stringify(data, null, 2), filename, "application/json");
}
