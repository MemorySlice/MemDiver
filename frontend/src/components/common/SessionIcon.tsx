export function SessionIcon({ name, size = 16 }: { name: string; size?: number }) {
  return <svg className="inline-block shrink-0 align-middle" width={size} height={size} aria-hidden="true">
    <use href={`/session-icons.svg#md-${name}`} />
  </svg>;
}
