/** Line illustration shown in the empty detail pane. */
export function EmptyVaultArt({ size = 320 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 320 320" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <g opacity=".9">
        <path d="M160 34v18M118 44l8 14M202 44l-8 14M92 70l13 8M228 70l-13 8" />
        <rect x="58" y="128" width="74" height="54" rx="8" transform="rotate(-14 95 155)" />
        <path d="M70 136l30 20 30-24" transform="rotate(-14 95 155)" />
        <rect x="196" y="118" width="78" height="50" rx="8" transform="rotate(16 235 143)" />
        <path d="M198 132h74M214 154h22" transform="rotate(16 235 143)" />
        <rect x="132" y="78" width="56" height="70" rx="8" transform="rotate(8 160 113)" />
        <circle cx="160" cy="104" r="8" transform="rotate(8 160 113)" />
        <path d="M160 112v14" transform="rotate(8 160 113)" />
      </g>
      <circle cx="160" cy="200" r="86" fill="var(--bg-pane)" />
      <circle cx="160" cy="200" r="70" />
      <circle cx="160" cy="200" r="30" />
      <path d="M160 186v10a6 6 0 0 1 0 12v6" />
      <path d="M118 158l14 14M202 158l-14 14M118 242l14-14M202 242l-14-14" strokeWidth="7" />
      <circle cx="160" cy="200" r="86" strokeWidth="2" opacity=".5" />
    </svg>
  );
}
