// Maps the app's severity and status words onto daisyUI color classes, so every page
// colors "high", "fail", "medium"... the same way. Class names are written out in full
// (not built from pieces) so Tailwind can see them.

export type Severity = "high" | "medium" | "info";
export type Status = "pass" | "warn" | "fail" | "unknown";

const SEV_BADGE: Record<string, string> = { high: "badge-error", medium: "badge-warning", info: "badge-info", good: "badge-success" };
const SEV_ALERT: Record<string, string> = { high: "alert-error", medium: "alert-warning", info: "alert-info", good: "alert-success" };
const STATUS_BADGE: Record<string, string> = { pass: "badge-success", warn: "badge-warning", fail: "badge-error", unknown: "badge-ghost" };
const STATUS_ALERT: Record<string, string> = { pass: "alert-success", warn: "alert-warning", fail: "alert-error", unknown: "" };
const STATUS_DOT: Record<string, string> = { pass: "status-success", warn: "status-warning", fail: "status-error", unknown: "status-neutral" };
const STATUS_TEXT: Record<string, string> = { pass: "text-success", warn: "text-warning", fail: "text-error", unknown: "text-base-content/50" };

/** `badge badge-sm badge-soft badge-error` for "high", and so on; unknown words get a neutral badge. */
export const sevBadge = (sev: string) => `badge badge-sm badge-soft ${SEV_BADGE[sev] ?? "badge-ghost"}`;
export const sevAlert = (sev: string) => `alert alert-soft ${SEV_ALERT[sev] ?? ""}`;
export const statusBadge = (status: string) => `badge badge-sm badge-soft ${STATUS_BADGE[status] ?? "badge-ghost"}`;
export const statusAlert = (status: string) => `alert alert-soft ${STATUS_ALERT[status] ?? ""}`;
export const statusDot = (status: string) => `status ${STATUS_DOT[status] ?? "status-neutral"}`;
export const statusText = (status: string) => STATUS_TEXT[status] ?? "";

/** daisyUI progress color for a 0-100 usage value. */
export const usageProgress = (pct: number) => (pct >= 90 ? "progress-error" : pct >= 75 ? "progress-warning" : "progress-primary");
