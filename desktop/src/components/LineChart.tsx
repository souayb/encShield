import { Text } from "../lib/i18n";
import { useState } from "react";

/**
 * Scrolling time-series line for live readings. Newest sample sits at the
 * right edge; the window holds `capacity` samples, so a short history starts
 * part-way across instead of stretching.
 */
export default function LineChart({
  values,
  max,
  capacity,
  intervalMs,
  format,
  label,
  height = 120,
  compact = false,
  color = "var(--color-primary)",
  marker,
}: {
  values: number[];
  max: number;
  capacity: number;
  intervalMs: number;
  format: (v: number) => string;
  label: string;
  height?: number;
  compact?: boolean;
  color?: string;
  /** Index of a sample to mark, e.g. the replay position. */
  marker?: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const x = (i: number) => ((capacity - values.length + i) / (capacity - 1)) * 100;
  const y = (v: number) => 100 - (Math.min(Math.max(v, 0), max) / max) * 100;
  const points = values.map((v, i) => `${x(i).toFixed(2)},${y(v).toFixed(2)}`).join(" ");
  const last = values.at(-1);

  function onMove(e: React.MouseEvent<HTMLDivElement>) {
    if (compact || values.length === 0) return;
    const r = e.currentTarget.getBoundingClientRect();
    const slot = Math.round(((e.clientX - r.left) / r.width) * (capacity - 1)) - (capacity - values.length);
    setHover(slot >= 0 && slot < values.length ? slot : null);
  }

  return (
    <div
      className={`line-chart relative ${compact ? "" : "rounded-box border border-base-300 bg-base-200"}`}
      style={{ height }}
      onMouseMove={onMove}
      onMouseLeave={() => setHover(null)}
      role="img"
      aria-label={`${label}: ${last === undefined ? "no data yet" : format(last)}`}
      title={compact && last !== undefined ? `${label}: ${format(last)}` : undefined}
    >
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
        {!compact && [25, 50, 75].map((g) => <line key={g} className="grid" x1="0" x2="100" y1={g} y2={g} vectorEffect="non-scaling-stroke" />)}
        {values.length > 1 && (
          <>
            <polygon points={`${x(0)},100 ${points} 100,100`} fill={color} opacity={0.14} />
            <polyline points={points} fill="none" stroke={color} strokeWidth={2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
          </>
        )}
        {marker !== undefined && values.length > 0 && <line className="marker" x1={x(marker)} x2={x(marker)} y1="0" y2="100" vectorEffect="non-scaling-stroke" />}
        {hover !== null && <line className="crosshair" x1={x(hover)} x2={x(hover)} y1="0" y2="100" vectorEffect="non-scaling-stroke" />}
      </svg>
      {hover !== null && (
        <div className="pointer-events-none absolute top-1.5 -translate-x-1/2 whitespace-nowrap rounded-field border border-base-300 bg-base-100 px-2 py-0.5 text-xs shadow" style={{ left: `${x(hover)}%` }}>
          <strong>{format(values[hover])}</strong>
          <span className="text-base-content/60"><Text message="{count} seconds ago" values={{ count: Math.round(((values.length - 1 - hover) * intervalMs) / 1000) }} /></span>
        </div>
      )}
    </div>
  );
}
