# Phone Connected — Technical Design Document

## 1. Purpose & Scope

This document translates the Phone Connected product description into an implementable architecture: system components, data models, API contracts, cross-platform scan execution strategy, and deployment topology. It assumes the proposed stack (React Native/TypeScript client, Rust security engine, Rust (Axum + sqlx) backend, PostgreSQL, Redis, Docker/Kubernetes).

Non-goals: this doc does not cover UI visual design, pricing/licensing, or marketing copy.

---

## 2. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│ Mobile App (React Native + TypeScript)                          │
│                                                                   │
│  ┌───────────────┐   ┌──────────────────┐   ┌─────────────────┐ │
│  │ UI Layer (RN) │   │ Native Modules   │   │ Rust Security    │ │
│  │ Dashboard,    │◄─►│ (Kotlin/Swift)   │◄─►│ Engine (FFI via  │ │
│  │ Scan Center,  │   │ OS-level probes  │   │ UniFFI/JNI)      │ │
│  │ Reports, etc. │   │                  │   │ scoring, TLS/DNS │ │
│  └───────────────┘   └──────────────────┘   │ analysis, rules  │ │
│                                               └─────────────────┘ │
└──────────────────────────────┬────────────────────────────────────┘
                                │ HTTPS (mTLS optional), only for
                                │ sync/report/threat-intel/consented
                                │ features — most scans run local-only
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│ Backend (Rust: Axum + sqlx)                                       │
│                                                                   │
│  API Gateway ─┬─ Auth Service                                     │
│               ├─ Device Service                                   │
│               ├─ Scan/History Service                             │
│               ├─ Report Service (PDF gen + export)                │
│               ├─ Threat Intel Proxy (IP/domain reputation)         │
│               └─ Notification Service (push)                      │
│                                                                   │
│  ┌────────────┐   ┌────────┐   ┌───────────────────────────┐     │
│  │ PostgreSQL │   │ Redis  │   │ Object Storage (S3/minio)  │     │
│  │ (durable)  │   │ (cache,│   │ (generated PDF reports)    │     │
│  │            │   │ rate-  │   │                             │     │
│  │            │   │ limit) │   │                             │     │
│  └────────────┘   └────────┘   └───────────────────────────┘     │
└─────────────────────────────────────────────────────────────────┘
```

**Key architectural principle:** the device is the primary compute and trust boundary. All OS-observable checks (root/jailbreak, encryption, permissions, network config) execute **on-device**. The backend exists for: account/device registry, historical trend storage, PDF report generation, opt-in threat-intel lookups, and push notifications. No raw scan payloads are required server-side unless the user opts into cloud history/reporting.

---

## 3. Mobile App Architecture

### 3.1 Layering

1. **UI Layer (React Native/TypeScript)** — Dashboard, Device Page, Network Page, Scan Center, History, Settings. Pure presentation + orchestration; no security logic.
2. **Bridge/Orchestration Layer (TypeScript)** — `ScanOrchestrator` service that sequences checks, aggregates results from native modules and the Rust engine, and computes UI-ready view models.
3. **Native Modules (Kotlin for Android / Swift for iOS)** — thin wrappers around OS APIs that TypeScript cannot reach directly:
   - Android: `SafetyNet`/Play Integrity API, root indicators (`su` binary, `Magisk` markers, build tags), `DevicePolicyManager` (device admin, encryption status), `AccessibilityManager` (accessibility services in use), `PackageManager` (installed apps, permissions, overlay/notification-listener grants), Wi-Fi/`ConnectivityManager` info, `KeyChain`/`KeyStore` for cert enumeration.
   - iOS: jailbreak heuristics (sandbox escape checks, suspicious file paths, `fork()` test — within App Store policy constraints), `MDM`/configuration profile enumeration, biometric (`LocalAuthentication`) status, `NEVPNManager` for VPN status, network reachability + Wi-Fi info (subject to iOS entitlement limits), certificate trust store queries.
4. **Rust Security Engine** — compiled as a static/shared library, bound into RN via `uniffi-rs` (generates Kotlin + Swift bindings from one Rust core). Owns platform-agnostic logic:
   - Security scoring algorithm (weighted rule evaluation → category score → overall score).
   - TLS/certificate chain validation and SSL-interception heuristics (compare observed chain against known public CA set; flag unexpected root CAs added to a device trust store, which the native layer surfaces).
   - DNS response sanity checks (DoH/DoT detection logic, resolver identification heuristics).
   - Report data model assembly (serializes to JSON consumed by the report generator).
   - Rule/threshold configuration (versioned, can be updated without app store release via a signed config pulled from backend, cached in Redis-fronted CDN).

Rationale for Rust in the core: a single, memory-safe, testable implementation of scoring/validation logic shared across iOS and Android avoids divergent reimplementation and reduces the risk of subtly different risk assessments per platform.

### 3.2 Why not put scoring logic in TypeScript?

Scoring/validation is the trust-sensitive core of the product. Keeping it in Rust (a) lets it be fuzzed/unit-tested independently of RN, (b) prevents easy tampering/inspection via JS bundle unpacking, and (c) allows future reuse in a CLI or backend context (e.g., server-side re-validation of an uploaded scan bundle) without a rewrite.

### 3.3 Local-first scan execution flow

```
User taps "Full Device Scan"
        │
        ▼
ScanOrchestrator (TS) requests permissions as needed
        │
        ▼
Native Modules collect raw OS facts  ──► JSON facts payload
        │
        ▼
Rust Engine.evaluate(facts, ruleset) ──► ScanResult { checks[], categoryScores, overallScore }
        │
        ▼
UI renders results; ScanResult persisted to local SQLite/MMKV store
        │
        ▼ (optional, user-initiated)
Sync to backend for history/report export / threat-intel enrichment
```

---

## 4. Backend Services (Rust: Axum + sqlx)

Modular monolith to start (single Axum binary, module boundaries enforced by Rust modules under `apps/backend/src`); split into separate services later only if scaling requires it (Threat Intel is the most likely first split, given external-call latency and rate limits).

Database access uses `sqlx` with runtime-checked queries (not the compile-time `query!` macros) against Postgres, so the crate builds without a live database connection at compile time. Auth uses `argon2` for password hashing and `jsonwebtoken` for access/refresh tokens; a custom `AuthUser` Axum extractor validates the bearer token per request.

| Module | Responsibility |
|---|---|
| `auth` | Account creation/login, JWT issuance (access + refresh), password hashing |
| `devices` | Device registry: one user → many devices, device metadata, last-seen |
| `scans` | Accepts opted-in scan summaries, stores history, exposes trend queries |
| `reports` | Renders a `ScanResult` (+ history deltas) into a PDF, stores in object storage, issues signed download/share URLs |
| `threat_intel` | Consent-gated proxy to external reputation providers (IP/domain/phishing/malware/botnet); caches results in Redis with TTL to control cost and avoid re-querying the same indicator |
| `notifications` | Push notification dispatch (APNs/FCM) for patch alerts, permission changes, VPN activation, cert changes, score changes |
| `ruleset` | Serves versioned/signed ruleset + scoring-weight config to clients |

The backend depends on `packages/security-engine` directly as a normal Rust library crate (not just through mobile's UniFFI bindings) — the `ruleset` module reuses its `Ruleset`/`ScoreBand` types rather than redefining the scoring config shape a second time in the backend.

### 4.1 Why sync is opt-in, not required

The product's privacy stance ("scans run locally whenever possible," "avoids collecting unnecessary personal data") means the backend must function as an optional value-add (history across devices, PDF export, threat intel, notifications) rather than a required dependency. The app must be fully usable — scan, view results, see score — with zero network calls to Phone Connected's own backend.

---

## 5. Data Model (PostgreSQL)

```
users
  id (uuid, pk)
  email (citext, unique, nullable — supports anonymous/device-only accounts)
  created_at, updated_at

devices
  id (uuid, pk)
  user_id (fk → users, nullable if unclaimed/anonymous device)
  platform (enum: ios | android)
  model, os_version, install_id (client-generated stable id, not IMEI/serial)
  last_seen_at
  created_at

scan_results
  id (uuid, pk)
  device_id (fk → devices)
  scan_type (enum: quick | full_device | network | privacy | config_review)
  overall_score (int, 0-100)
  score_band (enum: excellent | good | needs_attention | high_risk)
  category_scores (jsonb)   -- { device: 82, network: 70, apps: 90, privacy: 65 }
  findings (jsonb)          -- array of { checkId, severity, title, detail, recommendation }
  raw_ruleset_version (text) -- which config version produced this score, for reproducibility
  created_at

network_assessments
  id (uuid, pk)
  scan_result_id (fk → scan_results, nullable — network checks can stand alone)
  ssid_hash (text, nullable) -- hashed, never raw SSID, to limit fingerprinting
  encryption_type, is_open_network (bool)
  dns_config (jsonb)         -- resolver, DoH/DoT flags
  vpn_active (bool), vpn_protocol (text, nullable)
  tls_findings (jsonb)
  created_at

threat_intel_queries
  id (uuid, pk)
  user_id (fk → users)
  indicator_type (enum: ip | domain)
  indicator_hash (text)      -- hashed indicator; raw value not retained past provider call
  verdict (enum: clean | suspicious | malicious | unknown)
  provider (text)
  queried_at

reports
  id (uuid, pk)
  scan_result_id (fk → scan_results)
  storage_key (text)         -- object storage path
  format (enum: pdf)
  generated_at
  expires_at                 -- signed URL/report retention window

monitoring_events
  id (uuid, pk)
  device_id (fk → devices)
  event_type (enum: new_app | permission_change | vpn_activated | cert_installed |
                     patch_changed | network_changed | config_changed)
  detail (jsonb)
  created_at
```

Notes:
- `install_id` (not hardware serial/IMEI) is the device identity anchor — supports "avoid collecting unnecessary personal data."
- SSIDs and threat-intel indicators are stored hashed; the backend confirms consent status before a `threat_intel_queries` row is written.
- `findings`/`category_scores` are JSONB rather than fully normalized tables — the check catalog will evolve frequently (new checks added per OS release), and JSONB avoids a migration per new check while `raw_ruleset_version` keeps results reproducible/auditable.

---

## 6. API Contracts (REST, versioned under `/v1`)

```
POST   /v1/auth/register              → create account (optional; anonymous devices allowed)
POST   /v1/auth/login
POST   /v1/auth/refresh

POST   /v1/devices                    → register/claim a device
GET    /v1/devices/:id
PATCH  /v1/devices/:id

POST   /v1/scans                      → upload a completed on-device ScanResult (opt-in sync)
GET    /v1/scans/:id
GET    /v1/devices/:id/scans          → history, paginated, supports ?since= for trend queries

POST   /v1/scans/:id/report           → generate PDF report, returns signed URL
GET    /v1/reports/:id

POST   /v1/threat-intel/check         → { type: ip|domain, value } (requires consent flag on request)
                                          returns { verdict, provider, cachedAt }

GET    /v1/config/ruleset             → current signed scoring ruleset + weights (ETag-cached)

POST   /v1/devices/:id/notifications/register   → push token registration
GET    /v1/devices/:id/monitoring-events        → recent monitoring_events for change history
```

All endpoints require device-bound JWT except `/v1/config/ruleset` (public, cacheable). Threat-intel and report endpoints are rate-limited per device via Redis token buckets to bound third-party API cost.

---

## 7. Security Score Computation

- Each check produces a `{ id, severity: info|low|medium|high|critical, passed: bool }` result inside the Rust engine.
- Checks are grouped into categories (Device, Network, Apps, Privacy). Each category score = weighted average of its checks, weights defined in the versioned ruleset (server-configurable, client-cached, signed to prevent tampering).
- Overall score = weighted average of category scores; bands (`excellent/good/needs_attention/high_risk`) are threshold cutoffs on the overall score, also defined in the ruleset so thresholds can be tuned without a client release.
- Reproducibility: every `scan_results` row records `raw_ruleset_version` so historical scores don't silently shift if weights change later.

---

## 8. Threat Intelligence Integration

- Client never calls third-party reputation providers directly — all calls proxy through `ThreatIntelModule` so API keys stay server-side and requests can be rate-limited/cached.
- Request must carry an explicit per-call consent flag from the client (checked against a stored user consent preference); absent consent, the endpoint returns `403 consent_required`.
- Indicators (IPs/domains) are hashed before persistence in `threat_intel_queries`; only the verdict + provider + timestamp are durably retained, not a queryable raw indicator history.
- Redis caches provider responses by indicator hash with a TTL (e.g., 24h for domains, 6h for IPs) to reduce cost and provider rate-limit exposure.

---

## 9. Continuous Monitoring

- On-device: a lightweight background task (Android `WorkManager`, iOS `BGTaskScheduler`, subject to OS background-execution limits) periodically re-runs a cheap subset of checks (installed app diff, permission diff, VPN state, patch level) and compares against the last local snapshot.
- On detecting a change, the app writes a `monitoring_events` row (if sync is enabled) and triggers a local notification; if push is desired while the app is backgrounded/killed, the change is queued and reported to `NotificationModule` on next foreground/network availability — iOS/Android background limits mean this is best-effort, not real-time, and the product description reflects that ("optional monitoring").

---

## 10. Deployment

- **Backend**: Rust (Axum) binary containerized (Docker), deployed to Kubernetes for the threat-intel proxy and report generation (bursty, benefits from horizontal scaling); a single-node/simple deployment is sufficient at low scale before K8s is warranted.
- **PostgreSQL**: managed instance (RDS/Cloud SQL equivalent) with read replica once history-query volume justifies it.
- **Redis**: cache + rate-limiter, not a durability boundary — safe to flush.
- **Object storage**: S3-compatible, PDF reports with signed URL expiry (`reports.expires_at`), lifecycle policy to purge old reports per data-retention policy.
- **Config distribution**: ruleset JSON signed (e.g., Ed25519) at publish time; client verifies signature before applying, preventing a compromised CDN/edge from silently loosening scoring thresholds.

---

## 11. Privacy & Data Minimization Checklist

- [x] Scans execute locally by default; sync is opt-in.
- [x] No device serial/IMEI collected — synthetic `install_id` only.
- [x] SSIDs and threat-intel indicators hashed before storage.
- [x] Threat-intel calls require explicit per-call consent flag, enforced server-side.
- [x] Reports have expiring signed URLs, not public-permanent links.
- [x] Ruleset/config is the only unauthenticated endpoint, and it's non-personal.
- [ ] Data retention policy for `scan_results`/`monitoring_events` — needs a product decision (suggest: user-configurable retention window, default 12 months, hard delete on account deletion cascading through devices → scans → reports → object storage).

---

## 12. Open Questions for Product

1. Anonymous (no-account) usage — is local-only mode with zero backend calls a permanent tier, or a trial state before requiring signup?
2. Which threat-intel provider(s) are approved/budgeted (affects `ThreatIntelModule` provider abstraction design)?
3. Retention window for historical scans/reports and account-deletion SLA.
4. iOS constraints: several "jailbreak," background-monitoring, and Wi-Fi-detail checks are heavily restricted by App Store policy — confirm which iOS checks are contractually feasible before committing them to the UI copy.
