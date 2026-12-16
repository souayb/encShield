import type { Message } from "../lib/messages";
import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useState } from "react";
import { DriverInfo, listDrivers } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";

const OLD_YEARS = 6;

// Inbox drivers carry Windows' 2006 placeholder date, so age only means something for third-party ones.
// On macOS the system's own kernel extensions come from Apple.
const isMicrosoft = (d: DriverInfo) => /^microsoft/i.test(d.provider) || /^microsoft windows$/i.test(d.signer) || /^apple$/i.test(d.provider);
const isOld = (d: DriverInfo) => !isMicrosoft(d) && d.date !== null && Date.now() - Date.parse(d.date) > OLD_YEARS * 365 * 24 * 3600_000;

const VIEWS = {
  all: { label: "All", test: () => true },
  unsigned: { label: "Unsigned", test: (d: DriverInfo) => !d.signed },
  thirdParty: { label: "Third-party", test: (d: DriverInfo) => !isMicrosoft(d) },
  old: { label: "Older than {count} years", test: isOld },
} as const;
type View = keyof typeof VIEWS;

export default function Drivers() {
  const { t: ui } = useLanguage();
  const [drivers, setDrivers] = useState<DriverInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [view, setView] = useState<View>("all");

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      setDrivers(await listDrivers());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  const inView = useMemo(() => drivers.filter(VIEWS[view].test), [drivers, view]);
  const visible = useMemo(
    () =>
      inView
        .filter((d) => matchesSearch(search, d.device, d.provider, d.deviceClass, d.version, d.inf))
        .sort((a, b) => Number(a.signed) - Number(b.signed) || a.device.localeCompare(b.device)),
    [inView, search],
  );

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Drivers" /></h1>
          <p className="text-base-content/60">
            {hostOs === "macos"
              ? ui("Loaded kernel extensions and system extensions (network, endpoint security, drivers). They run with deep access to the system; third-party ones are the ones worth a look.")
              : ui("Drivers run with full access to the system. Unsigned and long-unmaintained third-party drivers are the ones worth a look.")}
          </p>
        </div>
        <button className="btn btn-sm" onClick={refresh} disabled={loading}>
          {loading ? ui("Loading…") : ui("Refresh")}
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}

      <div className="flex flex-wrap gap-2">
        {(Object.keys(VIEWS) as View[]).map((v) => (
          <button key={v} className={`btn btn-sm rounded-full ${view === v ? "btn-active" : ""}`} onClick={() => setView(v)}>
            {ui(VIEWS[v].label as Message, { count: OLD_YEARS })} <span className="text-base-content/60">{drivers.filter(VIEWS[v].test).length}</span>
          </button>
        ))}
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>
            {ui("Drivers: {count}", { count: visible.length })}
          </h2>
          <SearchField placeholder={ui("Filter drivers")} value={search} onChange={setSearch} />
        </div>
        {loading && drivers.length === 0 ? (
          <p className="text-base-content/60"><Text message="Reading installed drivers… this takes a few seconds." /></p>
        ) : searchExcludesEveryEntry(search, inView.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : visible.length === 0 ? (
          <p className="text-base-content/60"><Text message="None." /></p>
        ) : (
          <div className="overflow-x-auto">
            <table className="table table-sm">
              <thead>
                <tr>
                  <th><Text message="Device" /></th>
                  <th><Text message="Class" /></th>
                  <th><Text message="Provider" /></th>
                  <th><Text message="Driver version" /></th>
                  <th><Text message="Date" /></th>
                  <th><Text message="Signature" /></th>
                </tr>
              </thead>
              <tbody>
                {visible.map((d, i) => (
                  <tr key={`${d.inf}|${d.device}|${i}`}>
                    <td title={d.inf}>{d.device}</td>
                    <td className="text-base-content/60 text-xs">{d.deviceClass}</td>
                    <td>{d.provider}</td>
                    <td className="text-base-content/60 text-xs">{d.version}</td>
                    <td className="text-base-content/60 text-xs whitespace-nowrap">
                      {d.date ?? "—"}
                      {isOld(d) && <span className="badge badge-sm badge-soft badge-warning"><Text message="Old" /></span>}
                    </td>
                    <td className="text-xs">{d.signed ? <span title={d.signer}>{d.signer || "Signed"}</span> : <span className="badge badge-sm badge-soft badge-error"><Text message="Unsigned" /></span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
