import { memo } from "react";
import { useTranslation } from "react-i18next";

import { useMultiHexStore } from "@/stores/multi-hex-store";
import { BYTES_PER_ROW } from "./window-utils";

/** Lane accents, A–D, in the order the included dumps are listed. */
const LANE_COLORS = ["blue", "orange", "purple", "green"] as const;

function hexByte(byte: number): string {
  return byte.toString(16).padStart(2, "0");
}

interface ConsensusLaneRowProps {
  /** The dump this lane shows. */
  path: string;
  /** The dump's display name (falls back to the path). */
  name: string;
  /** Position among the shown lanes: picks the letter and the accent. */
  laneIndex: number;
  /** Absolute offset of the row's first byte. */
  rowStart: number;
  /** The consensus byte the lane is compared against. */
  getByteAt: (offset: number) => number | undefined;
  /** Defined where the plurality is contested; such a byte never "matches". */
  getConsensusGlyph: (offset: number) => string | undefined;
  /** Whether the active variance filter lets this offset be highlighted. */
  showVarianceHighlight: (offset: number) => boolean;
  /**
   * The failed-window signature. The lane reads absences straight from the
   * store, so a failed window must rotate this row the way it rotates the
   * consensus row's `getAbsenceAt` — the getters above only move on success.
   */
  chunkErrorKey: string;
}

/**
 * One dump's bytes under the consensus row, dimmed where they agree with it.
 *
 * Memoised so a pane re-render with unchanged row data does not rebuild
 * sixteen cells per lane per row; every input is a primitive or a getter whose
 * identity rotates exactly when the bytes it reads can change.
 */
export const ConsensusLaneRow = memo(function ConsensusLaneRow({
  path,
  name,
  laneIndex,
  rowStart,
  getByteAt,
  getConsensusGlyph,
  showVarianceHighlight,
}: ConsensusLaneRowProps) {
  const { t } = useTranslation("hex");
  const store = useMultiHexStore.getState();
  const color = `var(--md-accent-${LANE_COLORS[laneIndex]})`;
  return (
    <div className="hex-row font-mono md-bg-secondary" aria-label={t("consensusDetail.lane", { name })}>
      <span className="hex-offset font-semibold" style={{ color }} title={name}>
        {String.fromCharCode(65 + laneIndex)}
      </span>
      <span className="hex-bytes">
        {Array.from({ length: BYTES_PER_ROW }, (_, index) => {
          const offset = rowStart + index;
          const absence = store.absenceAt(path, offset);
          const byte = absence === null ? store.getByteAt(path, offset) : undefined;
          const matching = byte !== undefined && byte === getByteAt(offset) && getConsensusGlyph(offset) === undefined;
          return (
            <span key={index} data-offset={offset} data-col="hex"
              className={`hex-byte ${matching || byte === undefined ? "md-text-muted" : ""}`}
              style={{ marginLeft: index === 8 ? 6 : undefined, color: !matching && byte !== undefined && showVarianceHighlight(offset) ? color : undefined }}
              title={absence ?? (byte === undefined ? undefined : hexByte(byte))}>
              {byte === undefined ? "··" : matching ? "·" : hexByte(byte)}
            </span>
          );
        })}
      </span>
    </div>
  );
});
