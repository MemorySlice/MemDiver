/** Quote all fields and neutralize formulas in untrusted string values. */
export function downloadCsv(filename: string, records: readonly (readonly unknown[])[]): void {
  const csv = records.map((record) => record.map((field) => {
    const value = field === null || field === undefined ? "" : String(field);
    const literal = typeof field === "string" && (/^\s*[=+@-]/.test(value) || /^[\t\r\n]/.test(value))
      ? "'" + value : value;
    return '"' + literal.replaceAll('"', '""') + '"';
  }).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
