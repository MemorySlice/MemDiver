import { useId } from "react";
import { useTranslation } from "react-i18next";

import { HEAP_POLICIES, type HeapPolicy } from "@/api/types";

/** The backend default, shown while nothing has been chosen. */
const DEFAULT_HEAP_POLICY: HeapPolicy = "annotate";

/** The `<option>` value of the opt-in "Automatic (default)" choice. */
const AUTOMATIC_VALUE = "";

interface CommonProps {
  disabled?: boolean;
  testId?: string;
  /** Classes for the `<select>`, so each form keeps its own input idiom. */
  selectClassName?: string;
}

interface ExplicitProps extends CommonProps {
  /** `undefined` = not chosen; the select shows the backend default. */
  value: HeapPolicy | undefined;
  onChange: (next: HeapPolicy) => void;
  allowAutomatic?: false;
}

/**
 * Opt-in: an "Automatic (default)" first option meaning "send no policy".
 * `undefined` shows it, and choosing it reports `undefined`.
 */
interface AutomaticProps extends CommonProps {
  value: HeapPolicy | undefined;
  onChange: (next: HeapPolicy | undefined) => void;
  allowAutomatic: true;
}

type Props = ExplicitProps | AutomaticProps;

/**
 * `Annotate │ Mask metadata │ Off` — what the candidate reduction does with
 * the consensus heap roles. Shared by the Consensus tab's candidate filters
 * and the pipeline's search-reduce thresholds, so both word it the same way.
 */
export function HeapPolicySelect(props: Props) {
  const {
    value,
    disabled = false,
    testId,
    selectClassName = "w-32 px-2 py-1 rounded border border-[var(--md-border)] md-bg-secondary",
  } = props;
  const { t } = useTranslation("heap");
  const id = useId();
  const automatic = props.allowAutomatic === true && value === undefined;
  const current = value ?? DEFAULT_HEAP_POLICY;
  const hintKey = automatic ? "candidates.policy.autoHint" : `candidates.policy.${current}Hint`;

  const handleChange = (raw: string): void => {
    if (props.allowAutomatic) {
      props.onChange(raw === AUTOMATIC_VALUE ? undefined : (raw as HeapPolicy));
    } else {
      props.onChange(raw as HeapPolicy);
    }
  };

  return (
    <label htmlFor={id} className="flex flex-col gap-0.5" title={t("candidates.policy.hint")}>
      <span className="md-text-muted">{t("candidates.policy.label")}</span>
      <select
        id={id}
        data-testid={testId}
        value={automatic ? AUTOMATIC_VALUE : current}
        disabled={disabled}
        onChange={(e) => handleChange(e.target.value)}
        className={selectClassName}
      >
        {props.allowAutomatic && (
          <option value={AUTOMATIC_VALUE} title={t("candidates.policy.autoHint")}>
            {t("candidates.policy.auto")}
          </option>
        )}
        {HEAP_POLICIES.map((policy) => (
          <option key={policy} value={policy} title={t(`candidates.policy.${policy}Hint`)}>
            {t(`candidates.policy.${policy}`)}
          </option>
        ))}
      </select>
      <span className="text-[10px] md-text-muted max-w-[10rem]">
        {t(hintKey)}
      </span>
    </label>
  );
}
