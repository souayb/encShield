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
  old: { label: `Older than ${OLD_YEARS} years`, test: isOld },
} as const;
type View = keyof typeof VIEWS;

export default function Drivers() {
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
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Drivers</h1>
          <p className="muted">
            {hostOs === "macos"
              ? "Loaded kernel extensions and system extensions (network, endpoint security, drivers). They run with deep access to the system; third-party ones are the ones worth a look."
              : "Drivers run with full access to the system. Unsigned and long-unmaintained third-party drivers are the ones worth a look."}
          </p>
        </div>
        <button onClick={refresh} disabled={loading}>
          {loading ? "Loading…" : "Refresh"}
        </button>
      </header>

      {error && <div className="error">{error}</div>}

      <div className="chip-row">
        {(Object.keys(VIEWS) as View[]).map((v) => (
          <button key={v} className={`chip ${view === v ? "active" : ""}`} onClick={() => setView(v)}>
            {VIEWS[v].label} <span className="muted">{drivers.filter(VIEWS[v].test).length}</span>
          </button>
        ))}
      </div>

      <section className="card">
        <div className="card-header">
          <h2>
            {visible.length} driver{visible.length === 1 ? "" : "s"}
          </h2>
          <SearchField placeholder="Filter drivers" value={search} onChange={setSearch} />
        </div>
        {loading && drivers.length === 0 ? (
          <p className="muted">Reading installed drivers… this takes a few seconds.</p>
        ) : searchExcludesEveryEntry(search, inView.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : visible.length === 0 ? (
          <p className="muted">None.</p>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Class</th>
                  <th>Provider</th>
                  <th>Driver version</th>
                  <th>Date</th>
                  <th>Signature</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((d, i) => (
                  <tr key={`${d.inf}|${d.device}|${i}`}>
                    <td title={d.inf}>{d.device}</td>
                    <td className="muted small">{d.deviceClass}</td>
                    <td>{d.provider}</td>
                    <td className="muted small">{d.version}</td>
                    <td className="muted small nowrap">
                      {d.date ?? "—"}
                      {isOld(d) && <span className="badge sev-medium">Old</span>}
                    </td>
                    <td className="small">{d.signed ? <span title={d.signer}>{d.signer || "Signed"}</span> : <span className="badge sev-high">Unsigned</span>}</td>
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
