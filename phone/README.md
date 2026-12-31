# Phone Connected

Mobile security and device health app. See [docs/technical-design.md](docs/technical-design.md) for the full architecture, data model, and API contracts this scaffold implements.

## Layout

```
apps/backend/             Rust (Axum + sqlx) API — auth, devices, scans, reports, threat-intel, notifications, ruleset config
apps/mobile/               React Native (TypeScript) client — UI, native probe bridges, scan orchestration
packages/security-engine/  Rust core — scoring/validation logic, shared by the backend directly and exposed to iOS/Android via UniFFI
docs/technical-design.md   Architecture, data model, API contracts, open questions
Cargo.toml                 Workspace root for apps/backend + packages/security-engine
```

## Status

This is a scaffold: module boundaries, data models, and API routes match the design doc, but some service methods
return a `501 Not Implemented`-style `AppError::NotImplemented` where they'd need real object storage, PDF
rendering, push dispatch, or a threat-intel provider integration. Auth (register/login/refresh), device
registration, scan submission/history, consent-gated + Redis-cached threat-intel lookups, and the Ed25519-signed
`/v1/config/ruleset` endpoint are fully wired against Postgres/Redis and verified end-to-end.

The backend depends on `packages/security-engine` as a normal Rust library (not just via mobile's UniFFI bindings),
so the `/v1/config/ruleset` endpoint serves the same `Ruleset` type the scoring engine uses on-device — one
definition, not two.

### Native probe modules

`apps/mobile/android/` and `apps/mobile/ios/` now contain real native modules implementing the checks in
docs/technical-design.md section 3.1 (`DeviceProbe`, `NetworkProbe`, `AppProbe`, `PrivacyProbe`, `SecurityEngine`):

- **Android** (Kotlin, `apps/mobile/android/app/src/main/java/com/phoneconnected/`): real checks against
  `DevicePolicyManager`, `KeyguardManager`, `BiometricManager`, `ConnectivityManager`, `PackageManager`, etc.
  Builds with `./gradlew assembleDebug` / `assembleRelease` and runs on the Android 16 (API 36) emulator.
- **iOS** (Swift, `apps/mobile/ios/PhoneConnected/NativeModules/`): equivalent checks using `LocalAuthentication`,
  `NetworkExtension`/`getifaddrs`, `AVFoundation`/`Contacts`/`EventKit`/`CoreLocation`. Builds with Xcode 27
  and runs on the iOS simulator (the jailbreak check is skipped there: the simulator sees the Mac's file system).
  iOS's sandboxing also means
  several Android-side checks (cross-app inventory, device admin, overlay/notification-listener access) have no
  iOS equivalent at all; `AppProbe.swift` documents that explicitly rather than silently omitting them.
- **`SecurityEngineModule.kt`/`SecurityEngine.swift`** (both platforms): the JS-bridge marshalling logic is real,
  but the actual calls into `packages/security-engine` are placeholders. Wiring them for real requires
  cross-compiling the Rust crate to Android (cargo-ndk + NDK) and iOS (`aarch64-apple-ios` etc. into an
  XCFramework) and running `cargo run --bin uniffi-bindgen generate --language kotlin|swift` — both need
  toolchains unavailable in this sandbox (NDK's host tools are also x86_64-only on Linux; iOS needs Xcode).

### The app

Four tabs, in the same dark/light palette as the desktop Analyser:

- **Overview**: the security score, scores by area, what to fix first, and the admin access status.
- **Scan**: a full scan or a focused one (quick, configuration, network, privacy). Results open on their own
  page and are kept on the phone (**History** shows them with the score trend). Until the UniFFI bindings exist,
  the native `SecurityEngine` answers `NOT_IMPLEMENTED` and scans are scored by `src/lib/scoring.ts`, a copy of
  `packages/security-engine/src/scoring.rs` with the same weights and tests; keep the two in step.
- **Admin Access**: who has administrator-level access to the phone and when that changed.
  - Android (`AdminProbeModule.kt`): device administrators, device/profile owners, accessibility services and
    notification listeners (with install and update dates), plus root, developer options, USB and wireless debugging.
  - iOS (`AdminProbe.swift`): apps can't see other apps' privileges, so it reports jailbreak, injected code, an
    attached debugger, MDM management, a system proxy, and whether a passcode is set.
  - Neither OS keeps a history an app can read, so `src/lib/adminWatch.ts` compares snapshots (at launch, on
    returning to the foreground, every 2 minutes while open). On Android the module also watches the relevant
    settings and package installs while the app runs, so those changes are timed to the second; anything else is
    shown as "between" two checks. New changes badge the tab.
- **Device** and **Network** pages (from Overview): model, system, storage, memory, time since restart, and the
  live checks for each. Network also shows the connection itself: type, interface, IP addresses, DNS servers,
  Private DNS, metered/Low Data, VPN, and on Android Wi-Fi signal, link speed and band.
- **Storage & cleanup** (`PhoneToolsModule.kt` / `PhoneTools.swift`, rules in `src/lib/cleanup.ts`): how full the
  phone is, clearing this app's own cache, and the system "Free up space" tool (Android). With **Usage access**,
  which the page asks the user to allow in Settings, Android also lists caches over 50 MB (each opens that app's
  settings, since only the system may clear another app's cache) and apps not opened in 30 days (uninstall).
- **Apps** (Android): every installed app by size, last use, install date or name, with search, the system apps on
  request, and per app its source, sizes, App settings and **Uninstall**, which opens Android's own confirmation
  (`REQUEST_DELETE_PACKAGES`); nothing is removed without the user tapping OK there.
- On **iOS** an app can't see, size, clean or uninstall other apps, so Storage keeps to this app's cache and points
  to Settings › General › iPhone Storage, and Apps explains the same.

`phoneconnected://overview`, `…/scan`, `…/admin`, `…/history`, `…/device`, `…/network`, `…/storage` and `…/apps`
open a page directly.

## Local dev

```bash
docker compose up -d          # postgres, redis, minio
cd apps/backend && cp .env.example .env
cargo run --bin backend       # runs migrations on startup, then serves on :3000
cargo test                    # workspace-wide, includes security-engine scoring unit tests
```

The mobile app (`apps/mobile`) is a standalone React Native **0.88** project (New Architecture, React 19, React
Navigation 7) with its own `package-lock.json`; its native folders follow the official 0.88 template, with the probe
modules registered in `MainApplication.kt` and the Xcode project. Node 22.11+, JDK 17 and the Android SDK, or Xcode
with CocoaPods, are needed to build:

```bash
cd apps/mobile && npm ci
npm run typecheck
cd android && ./gradlew assembleDebug           # Android
cd ios && bundle install && bundle exec pod install && open PhoneConnected.xcworkspace   # iOS
```

CI: `.github/workflows/mobile.yml` typechecks the app, runs the security-engine tests, and on every change under
`phone/` builds a release **Android APK** (arm64 + x86_64, signed with the template's debug key, so it installs but
isn't for the Play Store) and an **unsigned iOS IPA** (re-sign it with your Apple developer certificate to install).
Pushing a `v*` tag attaches both to the GitHub Release. Wiring the Rust engine for real (see above) is still the next
step before either platform's `SecurityEngine` calls will do anything but return `NOT_IMPLEMENTED`.
