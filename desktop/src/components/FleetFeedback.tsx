import type { FleetReading } from "../lib/useFleetReading";

export default function FleetFeedback({ reading }: { reading: FleetReading<unknown> }) {
  if (reading.error) return <p className="error" role="alert">{reading.error}{reading.data !== undefined && " Showing the last successful reading."}</p>;
  if (reading.data === undefined) return <p className="muted" role="status">Loading…</p>;
  return null;
}
