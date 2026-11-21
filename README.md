# Projects

This repo hosts two independent products.

```
phone/    Phone Connected — mobile security & device health app (React Native + Rust backend)
desktop/  Desktop Analyser — Windows/macOS/Linux system + disk analyzer with a cleaner (Tauri + Rust + React)
```

[![Desktop Analyser promo video](desktop/docs/media/desktop-analyser-promo.jpg)](desktop/docs/media/desktop-analyser-promo.mp4)

## Builds

Every push builds installable apps in GitHub Actions (download them from the run's **Artifacts**):

| Workflow | Builds |
| --- | --- |
| `.github/workflows/desktop.yml` | Windows `.msi`/`.exe`, macOS universal `.dmg`, Linux `.AppImage`/`.deb`/`.rpm` |
| `.github/workflows/mobile.yml` | Android `.apk`, iOS `.ipa` (unsigned) |

Push a tag such as `v0.2.0` to publish all of them on a GitHub Release.

Each has its own README with setup instructions:

- [phone/README.md](phone/README.md)
- [desktop/README.md](desktop/README.md)
