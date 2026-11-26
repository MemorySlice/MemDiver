import type { ReactNode } from "react";

/**
 * Display a variance label beside a decorative color swatch.
 *
 * Assistive technology receives the label. The decorative chip has
 * aria-hidden.
 */
export interface VarianceSwatchProps {
  /** The `.md-variance-swatch` modifier, e.g. `variance-pointer`. */
  swatchClass: string;
  /** The visible word. Always rendered, since it is the accessible name. */
  label: ReactNode;
  /** `data-testid` for the chip itself, where a spec keys on it. */
  swatchTestId?: string;
  /** `data-testid` for the wrapper. */
  testId?: string;
  /** Extra classes on the wrapper (e.g. `md-text-muted`). */
  className?: string;
  /** Extra classes on the chip (e.g. `mt-0.5 shrink-0` for a list row). */
  swatchExtraClass?: string;
  /** Native tooltip on the wrapper, for an entry whose label needs explaining. */
  title?: string;
}

export function VarianceSwatch({
  swatchClass,
  label,
  swatchTestId,
  testId,
  className,
  swatchExtraClass,
  title,
}: VarianceSwatchProps) {
  const wrapper = "inline-flex items-center gap-1";
  const chip = `md-variance-swatch ${swatchClass}${swatchExtraClass ? ` ${swatchExtraClass}` : ""}`;
  return (
    <span
      data-testid={testId}
      className={className ? `${wrapper} ${className}` : wrapper}
      title={title}
    >
      <span aria-hidden="true" data-testid={swatchTestId} className={chip} />
      {label}
    </span>
  );
}
