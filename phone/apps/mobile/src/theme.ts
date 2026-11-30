// One palette for the whole app, matching the desktop Analyser's dark and light themes so the
// two products read as one family. Screens take colors from `useTheme()`, never hard-coded.

import { useColorScheme } from 'react-native';
import type { Severity } from './native/SecurityEngine';

export interface Palette {
  dark: boolean;
  bg: string;
  card: string;
  elevated: string;
  border: string;
  text: string;
  muted: string;
  faint: string;
  primary: string;
  onPrimary: string;
  success: string;
  warning: string;
  error: string;
  info: string;
}

const dark: Palette = {
  dark: true,
  bg: '#18181d',
  card: '#22222a',
  elevated: '#2e2e38',
  border: 'rgba(230,230,234,0.08)',
  text: '#e6e6ea',
  muted: '#9d9daa',
  faint: '#6b6b78',
  primary: '#5b8dee',
  onPrimary: '#ffffff',
  success: '#4cc38a',
  warning: '#f0b429',
  error: '#ff6b6b',
  info: '#6aa7f8',
};

const light: Palette = {
  dark: false,
  bg: '#f2f3f7',
  card: '#ffffff',
  elevated: '#e9ebf1',
  border: 'rgba(28,34,48,0.08)',
  text: '#1c2230',
  muted: '#5f6677',
  faint: '#9298a6',
  primary: '#3a6fdb',
  onPrimary: '#ffffff',
  success: '#1e9e62',
  warning: '#c98a00',
  error: '#d93b3b',
  info: '#2f80ed',
};

export function useTheme(): Palette {
  return useColorScheme() === 'light' ? light : dark;
}

export const space = { xs: 4, sm: 8, md: 12, lg: 16, xl: 24 } as const;
export const radius = { sm: 8, md: 12, lg: 16, pill: 999 } as const;

export const type = {
  largeTitle: { fontSize: 28, fontWeight: '700' as const, letterSpacing: -0.4 },
  title: { fontSize: 20, fontWeight: '700' as const, letterSpacing: -0.2 },
  headline: { fontSize: 16, fontWeight: '600' as const },
  body: { fontSize: 15 },
  caption: { fontSize: 13 },
  overline: { fontSize: 12, fontWeight: '600' as const, letterSpacing: 0.6, textTransform: 'uppercase' as const },
  number: { fontVariant: ['tabular-nums' as const] },
};

/** The color a severity is shown in: red for high and critical, amber for medium. */
export function severityColor(p: Palette, s: Severity): string {
  switch (s) {
    case 'critical':
    case 'high':
      return p.error;
    case 'medium':
      return p.warning;
    case 'low':
      return p.info;
    default:
      return p.muted;
  }
}

/** Score colors: green from 75 ("good"), amber from 50, red below. */
export function scoreColor(p: Palette, score: number | null): string {
  if (score === null) return p.faint;
  if (score >= 75) return p.success;
  if (score >= 50) return p.warning;
  return p.error;
}

/** A translucent tint of a color for chip and icon backgrounds (#rrggbb only). */
export function tint(hex: string, alpha: number): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha})`;
}
