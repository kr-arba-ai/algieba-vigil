export function StarMark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 30 30" aria-hidden>
      <path d="M15 2 L17.6 12.4 L28 15 L17.6 17.6 L15 28 L12.4 17.6 L2 15 L12.4 12.4 Z" fill="var(--gold)" />
    </svg>
  );
}

export function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <StarMark />
      <div className="leading-none">
        <div className="font-brand text-[11px] font-medium tracking-[.14em] text-muted">ALGIEBA</div>
        <div className="font-brand mt-0.5 text-[21px] font-bold text-fg">Vigil</div>
      </div>
    </div>
  );
}
