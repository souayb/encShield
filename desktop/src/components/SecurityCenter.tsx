import { useEffect, useMemo, useState } from "react";
import { CheckStatus, runSecurityChecks, SecurityCheck, SecurityReport } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";

const DEVICE = hostOs === "macos" ? "Mac" : "PC";
import QuarantineCard from "./QuarantineCard";

const STATUS_LABEL: Record<CheckStatus, string> = {
  pass: "Protected",
  warn: "Attention",
  fail: "At risk",
  unknown: "Unknown",
};

const STATUS_ORDER: Record<CheckStatus, number> = { fail: 0, warn: 1, unknown: 2, pass: 3 };

export default function SecurityCenter() {
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<Date | null>(null);

  async function run() {
    setLoading(true);
    setError(null);
    try {
      setReport(await runSecurityChecks());
      setLastRun(new Date());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    run();
  }, []);

  const grouped = useMemo(() => {
    const groups = new Map<string, SecurityCheck[]>();
    for (const check of report?.checks ?? []) {
      groups.set(check.category, [...(groups.get(check.category) ?? []), check]);
    }
    for (const checks of groups.values()) checks.sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);
    return [...groups.entries()];
  }, [report]);

  const counts = useMemo(() => {
    const c: Record<CheckStatus, number> = { pass: 0, warn: 0, fail: 0, unknown: 0 };
    for (const check of report?.checks ?? []) c[check.status]++;
    return c;
  }, [report]);

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Security</h1>
          <p className="muted">
            {report?.osName ? `${report.osName}${report.osBuild ? ` ${report.osBuild}` : ""}` : hostOs === "macos" ? "macOS security posture checkup" : "Windows security posture checkup"}
            {lastRun && ` · checked ${lastRun.toLocaleTimeString()}`}
          </p>
        </div>
        <button onClick={run} disabled={loading}>
          {loading ? "Checking…" : "Run checks again"}
        </button>
      </header>

      {error && <div className="error">{error}</div>}
      {report?.error && <div className="error">{report.error}</div>}

      {loading && !report && <div className="card">{hostOs === "macos" ? "Inspecting FileVault, Gatekeeper, firewall, updates and account settings…" : "Inspecting Defender, firewall, encryption and account settings… this can take a few seconds."}</div>}

      {report && report.supported && report.checks.length > 0 && (
        <>
          <div className="score-card card">
            <ScoreRing score={report.score} />
            <div className="score-summary">
              <h2>{scoreHeadline(report.score)}</h2>
              <div className="status-counts">
                <span className="badge fail">{counts.fail} at risk</span>
                <span className="badge warn">{counts.warn} attention</span>
                <span className="badge pass">{counts.pass} protected</span>
                {counts.unknown > 0 && <span className="badge unknown">{counts.unknown} unknown</span>}
              </div>
              {!report.isAdmin && counts.unknown > 0 && (
                <p className="muted small">{hostOs === "windows" ? 'Some checks need administrator rights. Restart the app with "Run as administrator" to read them.' : "Some settings couldn't be read on this Mac."}</p>
              )}
            </div>
          </div>

          {grouped.map(([category, checks]) => (
            <section key={category} className="card">
              <h2>{category}</h2>
              <ul className="check-list">
                {checks.map((check) => (
                  <li key={check.id} className="check-item">
                    <span className={`status-dot ${check.status}`} aria-hidden />
                    <div className="check-body">
                      <div className="check-title">
                        {check.title}
                        <span className={`badge ${check.status}`}>{STATUS_LABEL[check.status]}</span>
                      </div>
                      <div className="muted small">{check.detail}</div>
                      {check.remediation && <div className="remediation">How to fix: {check.remediation}</div>}
                    </div>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </>
      )}

      <QuarantineCard />
    </div>
  );
}

function scoreHeadline(score: number | null): string {
  if (score === null) return "Not enough information to score";
  if (score >= 90) return `Your ${DEVICE} is well protected`;
  if (score >= 70) return "Mostly protected — a few things to review";
  if (score >= 50) return "Several protections need attention";
  return `Your ${DEVICE} is at risk`;
}

function ScoreRing({ score }: { score: number | null }) {
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const value = score ?? 0;
  const tone = score === null ? "unknown" : value >= 90 ? "pass" : value >= 60 ? "warn" : "fail";
  return (
    <svg className={`score-ring ${tone}`} viewBox="0 0 100 100" role="img" aria-label={`Security score ${score ?? "unknown"}`}>
      <circle cx="50" cy="50" r={radius} className="ring-track" />
      <circle
        cx="50"
        cy="50"
        r={radius}
        className="ring-value"
        strokeDasharray={circumference}
        strokeDashoffset={circumference * (1 - value / 100)}
        transform="rotate(-90 50 50)"
      />
      <text x="50" y="56" textAnchor="middle" className="ring-text">
        {score ?? "–"}
      </text>
    </svg>
  );
}
