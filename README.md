# pkgdex v2.0

Lightweight, zero-bloat, cross-source package & release hub written in pure Go (Go 1.22+).
Ships as a **single desktop binary** (CLI + embedded Liquid Glass Web UI + stdio MCP server) and a **standalone native Android APK**, sharing one hardened core engine with **zero external runtime dependencies**.

```
                        ┌───────────────────────────────────────┐
                        │             pkgdex Core               │
  YAML Rules (1&2-stage)├──► Compiler ─► SSRF/Breaker Runner ───┤──► Desktop Liquid Glass UI (`pkgdex ui`)
  JSON / Hydra / F-Droid├──► O(1) Streaming Parser & Normalizer ┤──► CLI (`search` / `watch` / `get` / `sync`)
  RSS 2.0 & Atom 1.0    ├──► SemVer Ranker & Singleflight Probe ┤──► AI Agent MCP Server (`pkgdex mcp`)
                        │    Multi-Part Range Downloader + SHA  │──► Native Android APK (`mobile/` + `android/`)
                        └───────────────────────────────────────┘
```

## Highlights

- **Embedded Liquid Glass Desktop UI (`pkgdex ui` / `pkgdex serve`)**: Built-in SPA (`//go:embed`) with Discover, Watchlist, Real-Time SSE Download Center, Visual Rule Workshop, and Source Health panel — protected by per-session CSRF token (`X-Pkgdex-Token`) and loopback-only binding by default.
- **Release Watchlist Tracker (`pkgdex watch`)**: Track software across GitHub Releases, F-Droid, Hydra feeds, RSS/Atom, and custom HTML/JSON rules; semantic version comparison highlights updates and launches downloads in one click.
- **Multi-Part Concurrent Downloader (`pkgdex get -j 4`)**: Parallel HTTP `Range` chunking (`WriteAt`), automatic mirror failover, single-stream resume fallback, `Content-Range` validation, and full SHA-256 verification before atomic file promotion.
- **Universal Source Support**: Declarative 1-stage & 2-stage (`detail`) YAML scraping rules, schema v1 JSON, Hydra `downloads`, F-Droid `index-v2.json`, `.json.gz` (with 128 MiB gzip-bomb cap), and native **RSS 2.0 / Atom 1.0** XML feeds.
- **Defense-in-Depth**: Connect-time SSRF guard (`net.Dialer.ControlContext`), proxy DNS + legacy numeric IP guard (Fake-IP TUN compatible), per-rule `${ENV}` isolation, cross-origin/downgrade credential stripping, path-sandboxed MCP/UI debug endpoints, and persisted circuit breaker.
- **AI Agent Native (`pkgdex mcp`)**: Zero-dependency stdio JSON-RPC 2.0 MCP server exposing `search_packages`, `check_updates`, `validate_rules`, and `debug_rule`.
- **Standalone Android APK + Automated Releases**: Pure Android Framework UI (`android/`) + `.github/workflows/release.yml` for one-tag multi-OS binaries, `SHA256SUMS.txt`, and Android APK publishing.

## Quick Start

```bash
# Build & verify (offline-ready with bundled go.sum)
go vet ./...
go test -v ./...
go build -trimpath -ldflags="-s -w -X pkgdex/internal/engine.Version=2.0.3" -o pkgdex ./cmd/pkgdex

# Launch Liquid Glass Desktop UI (auto-opens browser)
./pkgdex ui

# CLI search, version watch, multi-part download & MCP
./pkgdex search -rules ./rules "ripgrep"
./pkgdex watch add -version 14.0.0 Ripgrep
./pkgdex watch check
./pkgdex get -j 4 -o app.zip -sha256 <64-hex> https://mirror1/app.zip https://mirror2/app.zip
./pkgdex mcp -rules ./rules
```

## Release & Android APK

- Push a `v*` tag (e.g. `git tag v2.0.0 && git push origin v2.0.0`) to trigger `.github/workflows/release.yml` and publish Windows/Linux/macOS binaries, `SHA256SUMS.txt`, and the Android arm64 APK automatically.
- Local Windows build: run `build.bat` (desktop) or `build-apk.bat` (Android APK).
