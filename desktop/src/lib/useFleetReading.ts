import { useEffect, useState } from "react";

export interface FleetReading<T> {
  data?: T;
  error?: string;
  updatedAt?: number;
}

export function useFleetReading<T>(load: () => Promise<T>, active: boolean, refresh: number, interval: number): FleetReading<T> {
  const [reading, setReading] = useState<FleetReading<T> & { load?: typeof load }>({});

  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let timer: number;
    async function read() {
      try {
        const data = await load();
        if (!stopped) setReading({ load, data, updatedAt: Date.now() });
      } catch (error) {
        if (!stopped) setReading((previous) => ({
          ...(previous.load === load ? previous : {}),
          load,
          error: error instanceof Error ? error.message : String(error),
        }));
      } finally {
        if (!stopped && interval > 0) timer = window.setTimeout(read, interval);
      }
    }
    void read();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [load, active, refresh, interval]);

  return reading.load === load ? reading : {};
}
