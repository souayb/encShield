# Projects

This repo hosts two independent products.

```
phone/    Phone Connected — mobile security & device health app (React Native + Rust backend)
desktop/  EncShield — Windows/macOS/Linux system + disk analyzer with a cleaner (Electron + Rust + React)
```

[![EncShield promo video](desktop/docs/media/desktop-analyser-promo.jpg)](desktop/docs/media/desktop-analyser-promo.mp4)

## Run EncShield with Electron on Windows

Install Node.js 22.19 or newer, then run these commands from the repository root in PowerShell.

```powershell
cd desktop
npm ci
npm start
```

The first launch downloads and verifies Electron, builds EncShield, and opens a desktop window.
To open directly to FaceLock, run `npm start -- --view=facelock` from `desktop`.

See the [Electron development and test commands](desktop/README.md#run-with-electron-on-windows),
the [Windows installer build](desktop/README.md#building-the-windows-installer), or
[how to run a prebuilt Windows copy](desktop/README.md#run-a-prebuilt-windows-copy).

## Builds

Every push builds installable apps in GitHub Actions (download them from the run's **Artifacts**):

| Workflow | Builds |
| --- | --- |
| `.github/workflows/desktop.yml` | Windows Electron `-setup.exe`, macOS universal `.dmg`, Linux `.AppImage`/`.deb`/`.rpm` |
| `.github/workflows/mobile.yml` | Android `.apk`, iOS `.ipa` (unsigned) |

Push a tag such as `v0.2.0` to stage the installers on a draft GitHub Release. Publish the draft after
the Desktop and Mobile tag workflows pass and the expected installers appear on the release.

Each has its own README with setup instructions:

- [phone/README.md](phone/README.md)
- [desktop/README.md](desktop/README.md)
