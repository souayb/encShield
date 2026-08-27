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
  Type-checked with `kotlinc` directly against `android.jar` + the React Native/AndroidX classpath (this sandbox
  is aarch64 Linux, and Android's `aapt2`/NDK host tools are x86_64-only, so a full `./gradlew assembleDebug`
  couldn't be run here — see below).
- **iOS** (Swift, `apps/mobile/ios/PhoneConnected/NativeModules/`): equivalent checks using `LocalAuthentication`,
  `NetworkExtension`/`getifaddrs`, `AVFoundation`/`Contacts`/`EventKit`/`CoreLocation`. Written but **unverified** —
  this sandbox has no Xcode/macOS, so nothing on the iOS side has been compiled. iOS's sandboxing also means
  several Android-side checks (cross-app inventory, device admin, overlay/notification-listener access) have no
  iOS equivalent at all; `AppProbe.swift` documents that explicitly rather than silently omitting them.
- **`SecurityEngineModule.kt`/`SecurityEngine.swift`** (both platforms): the JS-bridge marshalling logic is real,
  but the actual calls into `packages/security-engine` are placeholders. Wiring them for real requires
  cross-compiling the Rust crate to Android (cargo-ndk + NDK) and iOS (`aarch64-apple-ios` etc. into an
  XCFramework) and running `cargo run --bin uniffi-bindgen generate --language kotlin|swift` — both need
  toolchains unavailable in this sandbox (NDK's host tools are also x86_64-only on Linux; iOS needs Xcode).

## Local dev

```bash
docker compose up -d          # postgres, redis, minio
cd apps/backend && cp .env.example .env
cargo run --bin backend       # runs migrations on startup, then serves on :3000
cargo test                    # workspace-wide, includes security-engine scoring unit tests
```

The mobile app (`apps/mobile`) needs a full React Native environment (Xcode for iOS, Android SDK/NDK for Android)
to actually build and run — this repo has the native project folders and modules, but building requires those
toolchains. On a real dev machine: `cd apps/mobile/android && ./gradlew assembleDebug` (Android) or open
`apps/mobile/ios` in Xcode after `pod install` (iOS). Wiring the Rust engine for real (see above) is the next step
before either platform's `SecurityEngine` calls will do anything but return `NOT_IMPLEMENTED`.
