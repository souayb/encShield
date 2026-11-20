import { useEffect, useMemo, useState } from "react";
import { CheckStatus, runSecurityChecks, SecurityCheck, SecurityReport } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";
import { statusBadge, statusDot, statusText } from "../lib/ui";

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
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Security</h1>
          <p className="text-base-content/60">
            {report?.osName ? `${report.osName}${report.osBuild ? ` ${report.osBuild}` : ""}` : hostOs === "macos" ? "macOS security posture checkup" : "Windows security posture checkup"}
            {lastRun && ` · checked ${lastRun.toLocaleTimeString()}`}
          </p>
        </div>
        <button className="btn btn-sm" onClick={run} disabled={loading}>
          {loading ? "Checking…" : "Run checks again"}
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft">{error}</div>}
      {report?.error && <div className="alert alert-error alert-soft">{report.error}</div>}

      {loading && !report && <div className="card card-border bg-base-100 p-4 gap-3 flex-row items-center"><span className="loading loading-spinner loading-sm" />{hostOs === "macos" ? "Inspecting FileVault, Gatekeeper, firewall, updates and account settings…" : "Inspecting Defender, firewall, encryption and account settings… this can take a few seconds."}</div>}

      {report && report.supported && report.checks.length > 0 && (
        <>
          <div className="card card-border bg-base-100 p-5 flex-col items-center gap-5 sm:flex-row">
            <ScoreRing score={report.score} />
            <div className="flex flex-col gap-2">
              <h2 className="text-lg">{scoreHeadline(report.score)}</h2>
              <div className="flex flex-wrap gap-2">
                <span className="badge badge-sm badge-soft badge-error">{counts.fail} at risk</span>
                <span className="badge badge-sm badge-soft badge-warning">{counts.warn} attention</span>
                <span className="badge badge-sm badge-soft badge-success">{counts.pass} protected</span>
                {counts.unknown > 0 && <span className="badge badge-sm badge-soft badge-ghost">{counts.unknown} unknown</span>}
              </div>
              {!report.isAdmin && counts.unknown > 0 && (
                <p className="text-base-content/60 text-xs">{hostOs === "windows" ? 'Some checks need administrator rights. Restart the app with "Run as administrator" to read them.' : "Some settings couldn't be read on this Mac."}</p>
              )}
            </div>
          </div>

          {grouped.map(([category, checks]) => (
            <section key={category} className="card card-border bg-base-100 p-4 gap-3">
              <h2>{category}</h2>
              <ul className="list -mx-4 -mb-4">
                {checks.map((check) => (
                  <li key={check.id} className="list-row items-start">
                    <span className={`${statusDot(check.status)} mt-1.5`} aria-hidden />
                    <div className="flex flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-2 font-medium">
                        {check.title}
                        <span className={statusBadge(check.status)}>{STATUS_LABEL[check.status]}</span>
                      </div>
                      <div className="text-xs text-base-content/60">{check.detail}</div>
                      {check.remediation && (
                        <div className="alert alert-soft mt-1 px-3 py-2 text-xs">
                          <span>
                            <strong>How to fix:</strong> {check.remediation}
                          </span>
                        </div>
                      )}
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
  const value = score ?? 0;
  const tone = score === null ? "unknown" : value >= 90 ? "pass" : value >= 60 ? "warn" : "fail";
  return (
    <div
      className={`radial-progress ${statusText(tone)} shrink-0 text-2xl font-bold`}
      style={{ "--value": value, "--size": "7rem", "--thickness": "0.6rem" } as React.CSSProperties}
      role="progressbar"
      aria-valuenow={value}
      aria-label={`Security score ${score ?? "unknown"}`}
    >
      <span className="text-base-content">{score ?? "–"}</span>
    </div>
  );
}
