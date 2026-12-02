import { useRef, type PointerEvent } from "react";
import { useTranslation } from "react-i18next";

export const DEFAULT_COLUMN_WIDTH = 150;
const MIN_WIDTH = 72;
const MAX_WIDTH = 640;

export function ColumnResize({ column, width, onResize }: {
  column: string; width: number; onResize: (width: number) => void;
}) {
  const { t } = useTranslation("vol3");
  const drag = useRef<{ x: number; width: number } | null>(null);
  const resize = (next: number) => onResize(Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, next)));
  const stop = () => { drag.current = null; };
  const start = (event: PointerEvent<HTMLSpanElement>) => {
    event.preventDefault();
    event.currentTarget.focus();
    event.currentTarget.setPointerCapture(event.pointerId);
    drag.current = { x: event.clientX, width };
  };

  return <span role="separator" aria-orientation="vertical" aria-label={t("table.resize", { column })}
    aria-valuemin={MIN_WIDTH} aria-valuemax={MAX_WIDTH} aria-valuenow={width} tabIndex={0}
    className="absolute inset-y-0 right-0 w-2 touch-none cursor-col-resize hover:bg-[var(--md-border)] focus-visible:bg-[var(--md-border)]"
    onPointerDown={start}
    onPointerMove={(event) => {
      if (drag.current) resize(drag.current.width + event.clientX - drag.current.x);
    }}
    onPointerUp={stop} onPointerCancel={stop} onLostPointerCapture={stop}
    onKeyDown={(event) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      resize(width + (event.key === "ArrowRight" ? 16 : -16));
    }} />;
}
