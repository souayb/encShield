// The same line-icon set as the desktop Analyser (24×24 grid, 1.75 stroke), drawn with
// react-native-svg so icons stay crisp at any size and take any theme color.

import React from 'react';
import Svg, { Path } from 'react-native-svg';

const PATHS = {
  home: 'M4 11l8-7 8 7|M6 9.5V20h12V9.5|M10 20v-5h4v5',
  shield: 'M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z|M9 12l2 2 4-4',
  shieldAlert: 'M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z|M12 8v4.5|M12 15.5h.01',
  key: 'M15.5 7.5a3.5 3.5 0 1 1-4.9 3.2L4 17.3V20h2.7l.8-.8V17.5h1.7v-1.7h1.7l1.4-1.4a3.5 3.5 0 0 1 3.2-6.9z|M16.5 7.5h.01',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M12 7v5l3 2',
  scan: 'M4 8V5a1 1 0 0 1 1-1h3|M16 4h3a1 1 0 0 1 1 1v3|M20 16v3a1 1 0 0 1-1 1h-3|M8 20H5a1 1 0 0 1-1-1v-3|M4 12h16',
  phone: 'M7 3h10a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z|M11 18h2',
  wifi: 'M2.5 9a14 14 0 0 1 19 0|M5.5 12.5a9.5 9.5 0 0 1 13 0|M8.5 16a5 5 0 0 1 7 0|M12 19.5h.01',
  apps: 'M4 4h6v6H4z|M14 4h6v6h-6z|M4 14h6v6H4z|M14 14h6v6h-6z',
  eye: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z|M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  lock: 'M6 11h12v9H6z|M8.5 11V8a3.5 3.5 0 0 1 7 0v3',
  unlock: 'M6 11h12v9H6z|M8.5 11V8a3.5 3.5 0 0 1 6.8-1.2',
  bug: 'M9 7.5a3 3 0 0 1 6 0|M7 10h10v4a5 5 0 0 1-10 0z|M12 10v9|M3 13h4|M17 13h4|M4 7l3 3|M20 7l-3 3|M4 20l3.5-3|M20 20l-3.5-3',
  terminal: 'M4 5h16v14H4z|M7 10l3 2-3 2|M12 15h5',
  user: 'M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M4 21a8 8 0 0 1 16 0',
  bell: 'M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z|M10 20.5a2 2 0 0 0 4 0',
  accessibility: 'M12 3.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z|M5 8.5l7 1.5 7-1.5|M12 10v4|M9 21l3-7 3 7',
  building: 'M5 21V4h10v17|M15 9h4v12|M3 21h18|M8.5 8h3|M8.5 12h3|M8.5 16h3',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M3 12h18|M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z',
  alert: 'M12 3l10 18H2L12 3z|M12 10v4|M12 17.5h.01',
  check: 'M5 12.5l4.5 4.5L19 7.5',
  checkCircle: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M8 12.5l3 3 5-6',
  x: 'M6 6l12 12|M18 6L6 18',
  chevron: 'M9 6l6 6-6 6',
  chevronDown: 'M6 9l6 6 6-6',
  refresh: 'M20 11a8 8 0 0 0-14.8-4M4 4v4h4|M4 13a8 8 0 0 0 14.8 4M20 20v-4h-4',
  zap: 'M13 2L4 14h7l-1 8 9-12h-7l1-8z',
  disk: 'M4 5h16v14H4z|M4 13h16|M8 16.5h.01|M12 16.5h4',
  cpu: 'M6 6h12v12H6z|M9 9h6v6H9z|M9 2v4|M15 2v4|M9 18v4|M15 18v4|M2 9h4|M2 15h4|M18 9h4|M18 15h4',
  settings: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z|M19 12a7 7 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14 3h-4l-.5 2.6a7 7 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7 7 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2L10 21h4l.5-2.6a7 7 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z',
  info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M12 11v5|M12 7.5h.01',
} as const;

export type IconName = keyof typeof PATHS;

export default function Icon({ name, size = 20, color, strokeWidth = 1.75 }: { name: IconName; size?: number; color: string; strokeWidth?: number }) {
  return (
    <Svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round">
      {PATHS[name].split('|').map((d) => (
        <Path key={d} d={d} />
      ))}
    </Svg>
  );
}
