import ErrorDetails from "./ErrorDetails";
import { Text } from "../lib/i18n";
import type { FleetReading } from "../lib/useFleetReading";

export default function FleetFeedback({ reading }: { reading: FleetReading<unknown> }) {
  if (reading.error) return <p className="error" role="alert"><ErrorDetails error={reading.error} />{reading.data !== undefined && <>{" "}<Text message="Showing the last successful reading." /></>}</p>;
  if (reading.data === undefined) return <p className="muted" role="status"><Text message="Loading…" /></p>;
  return null;
}
