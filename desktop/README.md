# Desktop Analyser

Cross-platform (macOS + Windows) system analyzer with a cleaner component, built on Tauri (Rust core + web frontend).

## Layout

```
core/       desktop-core — plain Rust library, zero Tauri dependency. All real logic lives here:
              system_monitor.rs  CPU/memory/disk/process snapshot (sysinfo)
              disk_analyzer.rs   recursive folder-size tree scanner
              cleaner.rs         junk/cache/temp scan + safe delete (trash-based)
src-tauri/  Tauri shell — thin #[tauri::command] wrappers around desktop-core, window config, app entry point
src/        React + TypeScript frontend (System Monitor / Disk Analyzer / Cleaner tabs)
```

`core` is deliberately independent of Tauri so it can be built, tested, and reasoned about without a GUI toolkit —
`src-tauri` just exposes it to the frontend.

## Status

- **`desktop-core`**: real, fully verified. `cargo test -p desktop-core` passes 10 tests exercising actual system
  memory/CPU reads, real filesystem scanning, and the cleaner's core safety invariant (refuses to delete anything
  outside a directory it itself identified as a junk root).
- **Frontend** (`src/`): real, fully verified. `npm run build` type-checks with `tsc` and bundles with `vite`
  cleanly.
- **`src-tauri`** (the GUI shell itself): written, but **not compiled or run** in this environment. Tauri's Linux
  target needs `pkg-config` + GTK/webkit2gtk dev headers to build even just for `cargo check`, and this sandbox has
  neither the packages nor root access to install them. This isn't specific to the shipping targets either —
  building for actual macOS or Windows needs a Mac or Windows machine (or cross-compilation infra) regardless of
  what's available here. On a real dev machine: `npm install && npm run tauri dev`.

## The cleaner's safety model

`clean_items` will only delete a path if it falls under a directory `scan_cleaner_candidates` itself identified as
a junk root (`~/Library/Caches`, `%TEMP%`, etc. — see `junk_roots_for_current_os` in `core/src/cleaner.rs`) — a
path from the frontend that doesn't match is refused, even if the frontend has a bug. Deletion goes through the OS
trash/recycle bin (the `trash` crate) rather than permanent removal, except for items already inside the trash
itself, which are removed permanently (matching "empty trash" semantics). The frontend also requires an explicit
confirmation dialog before any deletion request is sent.

## Local dev (on macOS or Windows)

```bash
cd desktop
npm install
npm run tauri dev      # launches the app with hot reload
cargo test -p desktop-core   # or: cd core && cargo test
```
