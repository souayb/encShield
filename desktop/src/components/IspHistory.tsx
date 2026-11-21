import { hostOs } from "../lib/format";
import { useMemo, useState } from "react";
import { useRecorder } from "../lib/recorder";
import { FlowEntry } from "../lib/network";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";

const RANGES = [
  { label: "Last 24 h", ms: 24 * 3600_000 },
  { label: "Last 7 days", ms: 7 * 24 * 3600_000 },
  { label: "All history (30 days)", ms: Infinity },
];

/** Clients that carry all traffic through their own tunnel, so the ISP sees the tunnel instead of the sites. */
const TUNNEL_CLIENTS: Record<string, string> = {
  "stagentsvc.exe": "Netskope",
  "zsatunnel.exe": "Zscaler",
  "pangps.exe": "GlobalProtect",
  "vpnagent.exe": "Cisco Secure Client",
  "openvpn.exe": "OpenVPN",
  "wireguard.exe": "WireGuard",
  "nordvpn-service.exe": "NordVPN",
  "expressvpnd.exe": "ExpressVPN",
};

/** Tunnel/VPN clients that were online in the given flows. */
export function tunnelsSeen(flows: Iterable<FlowEntry>, since: number): string[] {
  const seen = new Set<string>();
  for (const f of flows) {
    const name = TUNNEL_CLIENTS[f.app.toLowerCase()];
    if (name && f.scope === "public" && f.lastSeen >= since) seen.add(name);
  }
  return [...seen].sort();
}

export interface IspRow {
  destination: string;
  /** A DNS name was looked up for it, so the name likely crossed the wire (plaintext DNS or TLS SNI). */
  named: boolean;
  names: string[];
  addresses: string[];
  ports: number[];
  apps: string[];
  firstSeen: number;
  lastSeen: number;
}

/** Groups public-internet flows by destination: what an ISP sees is the far end, not which app asked. */
export function ispRows(flows: Iterable<FlowEntry>, since: number): IspRow[] {
  const rows = new Map<string, IspRow & { nameSet: Set<string>; addrSet: Set<string>; portSet: Set<number>; appSet: Set<string> }>();
  for (const f of flows) {
    if (f.scope !== "public" || f.lastSeen < since) continue;
    const row = rows.get(f.hostKey) ?? {
      destination: f.hostLabel,
      named: false,
      names: [],
      addresses: [],
      ports: [],
      apps: [],
      firstSeen: f.firstSeen,
      lastSeen: f.lastSeen,
      nameSet: new Set<string>(),
      addrSet: new Set<string>(),
      portSet: new Set<number>(),
      appSet: new Set<string>(),
    };
    f.hostNames.forEach((n) => row.nameSet.add(n));
    f.addresses.forEach((a) => row.addrSet.add(a));
    row.portSet.add(f.remotePort);
    row.appSet.add(f.app);
    row.firstSeen = Math.min(row.firstSeen, f.firstSeen);
    row.lastSeen = Math.max(row.lastSeen, f.lastSeen);
    rows.set(f.hostKey, row);
  }
  return [...rows.values()]
    .map(({ nameSet, addrSet, portSet, appSet, ...r }) => ({
      ...r,
      named: nameSet.size > 0,
      names: [...nameSet].sort(),
      addresses: [...addrSet].sort(),
      ports: [...portSet].sort((a, b) => a - b),
      apps: [...appSet].sort(),
    }))
    .sort((a, b) => b.lastSeen - a.lastSeen);
}

function toCsv(rows: IspRow[]): string {
  const cell = (v: string) => `"${v.replace(/"/g, '""')}"`;
  const lines = [["destination", "name_visible", "names", "ip_addresses", "ports", "apps", "first_seen", "last_seen"].join(",")];
  for (const r of rows) {
    lines.push(
      [r.destination, r.named ? "likely" : "ip only", r.names.join(" "), r.addresses.join(" "), r.ports.join(" "), r.apps.join(" "), new Date(r.firstSeen).toISOString(), new Date(r.lastSeen).toISOString()]
        .map(cell)
        .join(","),
    );
  }
  return lines.join("\r\n");
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/** A running log, built from recorded connections, of what an internet provider could log about this PC. */
export default function IspHistory({ active }: { active: boolean }) {
  const { flows, historyStart, latest } = useRecorder(undefined, active);
  const [rangeIndex, setRangeIndex] = useState(0);
  const [search, setSearch] = useState("");

  const all = useMemo(() => {
    const ms = RANGES[rangeIndex].ms;
    return ispRows(flows.values(), ms === Infinity ? 0 : Date.now() - ms);
  }, [flows, rangeIndex]);
  const rows = useMemo(() => all.filter((r) => matchesSearch(search, r.destination, ...r.names, ...r.addresses, ...r.apps)), [all, search]);
  const named = all.filter((r) => r.named).length;
  const tunnels = useMemo(() => tunnelsSeen(flows.values(), 0), [flows]);

  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>Your ISP's log of you, from recorded history</h2>
        <div className="flex flex-wrap items-center gap-3">
          <select className="select select-sm w-auto" value={rangeIndex} onChange={(e) => setRangeIndex(Number(e.target.value))} aria-label="Time range">
            {RANGES.map((r, i) => (
              <option key={r.label} value={i}>
                {r.label}
              </option>
            ))}
          </select>
          <SearchField placeholder="Filter site, IP, or app" value={search} onChange={setSearch} />
          <button className="btn btn-sm" onClick={() => download(`isp-view-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(rows))} disabled={rows.length === 0}>
            Export CSV
          </button>
        </div>
      </div>
      <p className="text-base-content/60">
        Even with HTTPS, your provider sees <strong>every server address you connect to, when, and how much data flows</strong>. Unless your DNS is
        encrypted, it also sees <strong>each site name you look up</strong>, and the name usually travels in the clear in the HTTPS handshake (SNI). This
        list comes from the connections Desktop Analyser has recorded since {new Date(historyStart).toLocaleString()}, so it needs no admin rights.
        For proof of what actually crossed the wire, use the recording above. A VPN hides all of this from your ISP and shows it to the VPN provider
        instead.
      </p>
      {tunnels.length > 0 && (
        <div className="alert alert-info alert-soft">
          <strong>{tunnels.join(" and ")} is routing this PC's traffic.</strong> While it's connected, your ISP mostly sees encrypted
          connections to {tunnels.length > 1 ? "those services" : tunnels[0]}, not the sites below. {tunnels.length > 1 ? "They see" : `${tunnels[0]} sees`} the
          destinations instead; on a work PC that's your employer's security provider.
        </div>
      )}
      {latest && latest.dnsNamesKnown === 0 && all.length > 0 && (
        <div className="alert alert-info alert-soft">
          {hostOs === "macos"
            ? "macOS doesn't expose its DNS cache, so every server is listed by address. Site names may still be visible on the wire;"
            : "No site names could be read from this PC's DNS cache, so every server is listed by address. Site names may still be visible on the wire;"}{" "}
          use the recording above to check.
        </div>
      )}
      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title">Servers contacted</span>
          <span className="stat-value text-2xl">{all.length}</span>
        </div>
        <div className="stat">
          <span className="stat-title">Site name likely visible</span>
          <span className="stat-value text-2xl">{named}</span>
          <span className="stat-desc">looked up by name: plaintext DNS or SNI</span>
        </div>
        <div className="stat">
          <span className="stat-title">Address only</span>
          <span className="stat-value text-2xl">{all.length - named}</span>
          <span className="stat-desc">the ISP sees the IP, and can usually resolve whose it is</span>
        </div>
      </div>
      {searchExcludesEveryEntry(search, all.length, rows.length) ? (
        <SearchEmptyNotice onClear={() => setSearch("")} />
      ) : rows.length === 0 ? (
        <p className="text-base-content/60">Nothing recorded in this period yet. Recording runs in the background while Desktop Analyser is open.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="table table-sm">
            <thead>
              <tr>
                <th>Destination</th>
                <th>What it can read</th>
                <th>Addresses</th>
                <th>Ports</th>
                <th>Your apps</th>
                <th>First seen</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, 500).map((r) => (
                <tr key={r.destination}>
                  <td className="truncate max-w-xs" title={r.names.join("\n")}>
                    {r.destination}
                  </td>
                  <td className="whitespace-nowrap">
                    {r.named ? <span className="badge badge-sm badge-soft badge-warning">Name + address</span> : <span className="badge badge-sm badge-soft badge-info">Address</span>}
                  </td>
                  <td className="text-base-content/60 text-xs truncate" title={r.addresses.join("\n")}>
                    {r.addresses[0]}
                    {r.addresses.length > 1 && ` +${r.addresses.length - 1}`}
                  </td>
                  <td className="text-base-content/60 text-xs">{r.ports.join(", ")}</td>
                  <td className="text-xs truncate" title={r.apps.join("\n")}>
                    {r.apps.join(", ")}
                  </td>
                  <td className="text-base-content/60 text-xs whitespace-nowrap">{new Date(r.firstSeen).toLocaleString()}</td>
                  <td className="text-base-content/60 text-xs whitespace-nowrap">{new Date(r.lastSeen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > 500 && <p className="text-base-content/60 text-xs">Showing the 500 most recent of {rows.length}; Export CSV includes all of them.</p>}
    </section>
  );
}
