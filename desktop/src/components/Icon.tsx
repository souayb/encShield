// One consistent line-icon set for the navigation and page headers (24×24 grid, 1.75 stroke,
// drawn in currentColor so icons follow the theme and the active menu color). Inline, so
// there's no icon-font or package to load.

const PATHS = {
  monitor: "M3 12h4l3-8 4 16 3-8h4",
  shield: "M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z|M9 12l2 2 4-4",
  key: "M15.5 7.5a3.5 3.5 0 1 1-4.9 3.2L4 17.3V20h2.7l.8-.8V17.5h1.7v-1.7h1.7l1.4-1.4a3.5 3.5 0 0 1 3.2-6.9z|M16.5 7.5h.01",
  cpu: "M6 6h12v12H6z|M9 9h6v6H9z|M9 2v4|M15 2v4|M9 18v4|M15 18v4|M2 9h4|M2 15h4|M18 9h4|M18 15h4",
  network: "M7 7h13|M16 3l4 4-4 4|M17 17H4|M8 13l-4 4 4 4",
  eye: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z|M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  camera: "M15 10l5-3v10l-5-3|M3 7h12v10H3z",
  disk: "M4 5h16v14H4z|M4 13h16|M8 16.5h.01|M12 16.5h4",
  restore: "M4 12a8 8 0 1 0 2.6-5.9L4 8.5|M4 4v4.5h4.5|M12 8v4.5l3 1.8",
  broom: "M14 4l-4 8|M6.5 12h7l1.5 8H5z|M9 16v4|M12 16v4",
  power: "M12 3v8|M6.3 6.6a8 8 0 1 0 11.4 0",
  apps: "M4 4h6v6H4z|M14 4h6v6h-6z|M4 14h6v6H4z|M14 14h6v6h-6z",
  chip: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M12 2v3|M12 19v3|M2 12h3|M19 12h3|M4.9 4.9l2.1 2.1|M17 17l2.1 2.1|M4.9 19.1L7 17|M17 7l2.1-2.1",
  zap: "M13 2L4 14h7l-1 8 9-12h-7l1-8z",
  gauge: "M12 14l4-4|M3.3 17a9 9 0 1 1 17.4 0",
  record: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  face: "M4 8V5a1 1 0 0 1 1-1h3|M16 4h3a1 1 0 0 1 1 1v3|M20 16v3a1 1 0 0 1-1 1h-3|M8 20H5a1 1 0 0 1-1-1v-3|M9 10h.01|M15 10h.01|M9.5 15a3.5 3.5 0 0 0 5 0",
  sparkle: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z|M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16z",
  server: "M4 4h16v6H4z|M4 14h16v6H4z|M8 7h.01|M8 17h.01",
  menu: "M4 6h16|M4 12h16|M4 18h16",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M12 2v2|M12 20v2|M4.9 4.9l1.4 1.4|M17.7 17.7l1.4 1.4|M2 12h2|M20 12h2|M4.9 19.1l1.4-1.4|M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z",
  refresh: "M20 11a8 8 0 0 0-14.8-4M4 4v4h4|M4 13a8 8 0 0 0 14.8 4M20 20v-4h-4",
  download: "M12 4v11|M7 10l5 5 5-5|M5 20h14",
  terminal: "M4 5h16v14H4z|M7 10l3 2-3 2|M12 15h5",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M3 12h18|M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z",
  alert: "M12 3l10 18H2L12 3z|M12 10v4|M12 17.5h.01",
  user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M4 21a8 8 0 0 1 16 0",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M12 7v5l3 2",
  chevron: "M9 6l6 6-6 6",
  wall: "M3 5h18v14H3z|M3 9.7h18|M3 14.3h18|M9 5v4.7|M15 5v4.7|M6 9.7v4.6|M12 9.7v4.6|M18 9.7v4.6|M9 14.3V19|M15 14.3V19",
  bell: "M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z|M10 20.5a2 2 0 0 0 4 0",
} as const;

export type IconName = keyof typeof PATHS;

export default function Icon({ name, className = "size-4" }: { name: IconName; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={`shrink-0 ${className}`} fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {PATHS[name].split("|").map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}

/** The product mark, the same shield as the app icon. */
export function Logo({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden>
      <defs>
        <linearGradient id="logo-bg" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#26335f" />
          <stop offset="1" stopColor="#151a33" />
        </linearGradient>
        <linearGradient id="logo-shield" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#6b9cf5" />
          <stop offset="1" stopColor="#4a7be0" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill="url(#logo-bg)" />
      <path d="M32 9 L50 16 V30 C50 42 42.5 50.5 32 55 C21.5 50.5 14 42 14 30 V16 Z" fill="url(#logo-shield)" />
      <path d="M23.5 31.5 L29.5 37.5 L41 25.5" fill="none" stroke="#fff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
