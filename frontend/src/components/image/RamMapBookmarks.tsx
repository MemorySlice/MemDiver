import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  readRamMapBookmarks, writeRamMapBookmarks, type RamMapBookmark,
} from "./ram-map-navigation";

const button = "px-2 py-1 border rounded border-[var(--md-border)]";
const address = (pfn: number) => `0x${(BigInt(pfn) * 4096n).toString(16)}`;

export function RamMapBookmarks({ captureId, current, onRestore }: {
  captureId: string;
  current?: RamMapBookmark;
  onRestore: (bookmark: RamMapBookmark) => void;
}) {
  const { t } = useTranslation("image");
  const [bookmarks, setBookmarks] = useState(() => readRamMapBookmarks(captureId));
  const [error, setError] = useState(false);

  function save(next: RamMapBookmark[]) {
    try {
      writeRamMapBookmarks(captureId, next);
      setBookmarks(next);
      setError(false);
    } catch {
      setError(true);
    }
  }

  const saved = current && bookmarks.some(({ pfn, frames }) => pfn === current.pfn && frames === current.frames);
  return <section className="space-y-1" aria-label={t("ramMap.bookmarks.region")}>
    {current && <button type="button" className={button} disabled={saved}
      onClick={() => save([...bookmarks, current])}>
      {saved ? t("ramMap.bookmarks.added") : t("ramMap.bookmarks.add")}
    </button>}
    {error && <p role="alert">{t("ramMap.bookmarks.saveFailed")}</p>}
    {bookmarks.length > 0 && <details>
      <summary>{t("ramMap.bookmarks.summary", { total: bookmarks.length })}</summary>
      <ul className="space-y-1">
        {bookmarks.map((bookmark, index) => {
          const range = `${address(bookmark.pfn)}–${address(bookmark.pfn + bookmark.frames)}`;
          return <li className="flex gap-2" key={`${bookmark.pfn}:${bookmark.frames}`}>
            <button type="button" className={button} onClick={() => onRestore(bookmark)}>{range}</button>
            <button type="button" className={button} aria-label={t("ramMap.bookmarks.removeLabel", { range })}
              onClick={() => save(bookmarks.filter((_, i) => i !== index))}>{t("common:remove")}</button>
          </li>;
        })}
      </ul>
    </details>}
  </section>;
}
