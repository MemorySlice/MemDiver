import { useTranslation } from "react-i18next";

import { useHexStore } from "@/stores/hex-store";
import { byteToHex } from "@/utils/hex-codec";

export function ImageSelectionInspector() {
  const { t } = useTranslation("hex");
  const cursor = useHexStore((state) => state.cursorOffset);
  const selection = useHexStore((state) => state.selection);
  const view = useHexStore((state) => state.viewMode);
  const base = useHexStore((state) => state.vaSpanStart);
  const chunkVersion = useHexStore((state) => state.chunkVersion);
  const pageStateVersion = useHexStore((state) => state.pageStateVersion);
  if (cursor === null || view !== "va") return null;

  // Read through the same chunk and page-state caches as the hex grid.
  void chunkVersion;
  void pageStateVersion;
  const { getByteAt, getPageStateAt } = useHexStore.getState();
  const start = selection ? Math.min(selection.anchor, selection.active) : cursor;
  const length = selection ? Math.abs(selection.active - selection.anchor) + 1 : 1;
  const address = `0x${(BigInt(base) + BigInt(start)).toString(16)}`;
  const pageState = getPageStateAt(cursor);
  const bytes = Array.from({ length: Math.min(16, length) }, (_, index) => {
    const offset = start + index;
    const state = getPageStateAt(offset);
    if (state && state !== "CAPTURED") return undefined;
    return getByteAt(offset);
  });
  return (
    <section className="border-b border-[var(--md-border)] p-3 text-xs" aria-label={t("imageSelection.title")}>
      <h3 className="font-semibold uppercase tracking-wide md-text-secondary">{t("imageSelection.title")}</h3>
      <dl className="mt-2 space-y-2">
        <div>
          <dt className="md-text-secondary">{t("imageSelection.address")}</dt>
          <dd className="font-mono break-all">{address}</dd>
        </div>
        <div>
          <dt className="md-text-secondary">{t("imageSelection.bytes", { count: length })}</dt>
          <dd className="font-mono break-words">{bytes.map((byte) => byte === undefined ? "—" : byteToHex(byte)).join(" ")}{length > bytes.length && " …"}</dd>
        </div>
        {pageState && <div>
          <dt className="md-text-secondary">{t("imageSelection.pageAtCursor")}</dt>
          <dd>{t(`imageSelection.state.${pageState}`)}</dd>
        </div>}
      </dl>
    </section>
  );
}
