import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { PagingOverride } from "@/api/image";

export const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";

/** Hex text to a PGD; null when it is not a hex address. */
function parsePgd(text: string): number | string | null {
  if (!/^(0x)?[0-9a-f]+$/i.test(text)) return null;
  const value = BigInt(text.toLowerCase().startsWith("0x") ? text : `0x${text}`);
  return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : `0x${value.toString(16)}`;
}

/** Shared manual paging disclosure and request validation. */
export function useManualPaging(disabled: boolean, advanced = false) {
  const { t } = useTranslation("image");
  const [pgd, setPgd] = useState("");
  const [arch, setArch] = useState("");
  const [vaBits, setVaBits] = useState("");

  function readPaging(): PagingOverride | undefined | null {
    const parsed = pgd.trim() ? parsePgd(pgd.trim()) : undefined;
    if (parsed === null) return null;
    if (parsed === undefined && !arch && !vaBits) return undefined;
    return {
      page_size: 4096,
      ...(parsed !== undefined ? { pgd_phys: parsed } : {}),
      ...(arch ? { arch } : {}),
      ...(vaBits ? { va_bits: Number(vaBits) } : {}),
    };
  }

  const pagingFields = (
        <details data-testid="paging-section">
          <summary className="cursor-pointer md-text-secondary">{t(advanced ? "views.pagingAdvanced" : "views.paging")}</summary>
          <fieldset disabled={disabled} className="space-y-1 pt-1">
            <label className="block space-y-0.5"><span className="md-text-secondary">{t("views.pgdPhys")}</span>
              <input type="text" value={pgd} className={inputClass} data-testid="paging-pgd"
                placeholder={t("views.pgdPlaceholder")} onChange={(e) => setPgd(e.target.value)} /></label>
            <div className="grid grid-cols-2 gap-1">
              <label className="block space-y-0.5"><span className="md-text-secondary">{t("views.arch")}</span>
                <select value={arch} className={inputClass} data-testid="paging-arch"
                  onChange={(e) => setArch(e.target.value)}>
                  <option value="">{t("views.auto")}</option>
                  <option value="x86_64">x86_64</option><option value="aarch64">aarch64</option></select></label>
              <label className="block space-y-0.5"><span className="md-text-secondary">{t("views.vaBits")}</span>
                <select value={vaBits} className={inputClass} data-testid="paging-vabits"
                  onChange={(e) => setVaBits(e.target.value)}>
                  <option value="">{t("views.auto")}</option>
                  <option value="48">48</option><option value="57">57</option><option value="39">39</option></select></label>
            </div>
          </fieldset>
        </details>
  );
  return { readPaging, pagingFields };
}
