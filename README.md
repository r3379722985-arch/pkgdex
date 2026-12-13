# pkgdex

Lightweight, declarative multi-source package & release meta-indexer written in pure Go (Go 1.22+, zero bloat).

## Features

- **Engine/Source Decoupling**: External `rules/*.yaml` (1-stage & 2-stage `detail` HTML/JSON scraping) + `feeds.json` static subscriptions (schema v1, Hydra `downloads`, F-Droid `index-v2.json`, root arrays, and `.json.gz`).
- **Ready-to-Use Open-Source Rules**: Bundled `github-repos.yaml`, `github-releases.yaml` (two-stage release assets), and `fdroid-apps.yaml`; update rules anytime with `pkgdex sync`.
- **Download & Verify Loop**: `pkgdex get` supports multi-mirror failover, HTTP `Range` resume, and automatic SHA-256 verification before promoting files.
- **Resilience & Security**:
  - Connect-time SSRF guard (`net.Dialer.ControlContext`) + proxy DNS/numeric-IP guard (compatible with local proxies and Fake-IP TUN `198.18.0.0/15`).
  - Per-rule `${ENV}` isolation (`PKGDEX_<RULE_ID>_*` + `-allow-env ruleID:VAR`) and credential stripping on cross-host / HTTPS->HTTP redirects.
  - Persistent per-source circuit breaker (3 consecutive failures -> 5m cooldown; bypass via `-no-breaker`).
  - Auto HTML charset decoding (`GBK`/`GB18030`/`Shift-JIS`), `Retry-After` backoff, and batched `-check` link probing.
- **AI Agent Native (`pkgdex mcp`)**: Zero-dependency stdio JSON-RPC 2.0 MCP server exposing `search_packages`, `validate_rules`, and `debug_rule`.
- **Standalone Android APK**: `mobile/` gomobile bridge + pure Android Framework UI (DayNight theme, SAF `.yaml`/`.json`/`.json.gz` import, `DownloadManager` integration, one-click GitHub Actions APK build).

## Quick Start

```bash
go test -v ./...
go build -trimpath -ldflags="-s -w -X pkgdex/internal/engine.Version=1.1.3" -o pkgdex ./cmd/pkgdex

# Search & probe
./pkgdex search -rules ./rules "ripgrep"
./pkgdex search -rules ./rules -os android "via"

# Multi-mirror download with SHA-256 verification
./pkgdex get -o app.zip -sha256 <64-hex> https://mirror1/app.zip https://mirror2/app.zip

# Sync a rule or JSON rule manifest
./pkgdex sync -url https://example.org/rules-manifest.json -rules ./rules

# Start stdio MCP server for AI agents
./pkgdex mcp -rules ./rules
```

## Standalone Android APK

Push to GitHub and trigger `.github/workflows/android.yml` to download `pkgdex-android-arm64-apk`, or run `build-apk.bat` locally with Go + Android SDK/NDK + Gradle installed.
