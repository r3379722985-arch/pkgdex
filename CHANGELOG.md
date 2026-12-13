# Changelog

## v2.0.3
- **Critical Security Fix (Web UI Auth)**: Fixed `requireToken` middleware in `internal/ui/server.go` so all `/api/*` endpoints actually enforce session token validation (`403 Forbidden` when missing/invalid), restricting `?token=` query auth strictly to `GET /api/events` (SSE) while requiring `X-Pkgdex-Token` header on all other endpoints.
- **Security Hardening**: Restricted Web UI `/api/sources/feed` and `/api/backup` feed URLs to `http://`/`https://` (preventing local filesystem probing), validated `http://`/`https://` schemes on RSS `<link>` values in `buildRSSItem`, and guarded all rendered `href` links in the Web UI (`app.js`) to `http://`/`https://`/`magnet:`.
- **Downloader & Multi-Asset Checksum Fixes**: Exported `ResolveDownloadOutPath`/`InferDownloadFilename` and added single-fetch `ResolveChecksum` with filename fallback so `pkgdex get -checksum-url` works with directory `-o`, URL query strings, and custom filenames, and Web UI concurrent duplicate downloads (`same-2.bin`) resolve checksums using their original/URL filename; stopped `enrichItem` from assigning a single asset digest as item-wide `Item.SHA256` when multi-asset releases (e.g. `github-releases.yaml`) return multiple distinct digests, and removed erroneous download buttons from `page_url` links in the Detail Drawer.
- **Concurrency, Resilience & XML Validation**: Locked `stateMu` in `handleBreakerReset`, merged `handleWatchlistCheck` results into the latest watchlist to avoid clobbering concurrent edits, allowed Web UI search/info/watchlist to skip broken YAML rules (surfacing them in `report.Errors`) instead of failing with HTTP 500, and hardened RSS/Atom XML streaming (`validateXMLStream` & `StreamSearchXMLFeed`) to reject multiple roots, unsupported roots, and truncated local XML feeds with `xml.HTMLEntity` enabled.
- **Tests, CI & Android**: Fixed `TestUIServerSecurityRuleEditorWatchlistBackupAndDownloads` (invalid JSON literals) and `TestCLIWatchSubcommands` (missing empty `norules` dir), expanded security/checksum/XML/multi-asset test coverage, aligned `.github/workflows/release.yml` module verification (`go mod download` + `verify` + `tidy` diff check), and updated Android feed dialog hints for RSS/Atom.

## v2.0.2
- Fixed two compilation issues from v2.0.1 (`ResolveChecksumFromURL` now uses `doFetchBody`; `SaveRuleContent` now uses `indexExistingRuleIDs` and also prevents overwriting another rule's filename with a different ID).
- Hardened UI & shutdown: `resolveRuleInDir` enforces `.yaml`/`.yml` regular files; `DownloadManager.Shutdown()` closes SSE streams cleanly for instant `Ctrl+C` exit; Download Center supports `checksum_url` auto-resolution and per-asset download buttons in the Detail Drawer.
- Added `pkgdex doctor` self-diagnostic subcommand.
- Android & Release polish: bundled `github-releases.yaml` into Android assets, added `Mobile.SyncRules` / `Mobile.ResetBreaker` with in-app UI, and named release APKs `pkgdex-<ver>-android-arm64.apk`.

## v2.0.1
- **RFC 9110 Parallel Download Hardening & Checksum Auto-Resolution**: Added `If-Range` and strong `ETag` consistency verification across concurrent Range chunks, skipped wasteful same-URL fallback on SHA-256 mismatch, and added `ResolveChecksumFromURL` / `pkgdex get -checksum-url` (GNU `sha256sum`, BSD `SHA256`, and single-hash `.sha256` manifests) plus GitHub Releases native `assets.*.digest` support.
- **Live YAML Rule Editor & Config Backup/Restore**: Added in-browser YAML Rule Editor (`GET/PUT/DELETE /api/rules/content` with pre-save compilation & duplicate-ID guard), broken-rule visibility in UI, JSON config Backup/Restore (`/api/backup`), Watchlist CSV export, and Windows `pkgdex-ui.bat` launcher.
- **Security & Concurrency Hardening**: Protected ALL `/api/*` routes (including GET and SSE `?token=`) with `X-Pkgdex-Token` + CSP header, eliminated concurrent download filename collisions via atomic path reservation, hardened XML stream validation with tag-depth tracking & `xml.HTMLEntity`, enriched bare-version Atom release titles (e.g. GitHub `releases.atom`), and removed double reader wrapping in feed streaming.
- **MCP 2026-07-28 Spec Compliance**: Added tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `additionalProperties: false` on `check_updates`, and JSON-RPC `-32602` protocol error for unknown tools.

## v2.0.0
- **Embedded Liquid Glass Desktop Web UI (`pkgdex ui` / `pkgdex serve`)**: Zero-dependency `//go:embed` SPA featuring 5 workspaces (Discover + detail drawer, Watchlist update tracker, Real-Time SSE Multi-Part Download Center, Visual Rule Workshop, and Source Health / Circuit Breaker panel) with per-session CSRF token protection and sandboxed debug paths.
- **Release Watchlist (`pkgdex watch` & MCP `check_updates`)**: Persistent `watchlist.json` tracking across all configured rules and feeds with semantic version comparison and one-click mark/download.
- **Multi-Part Concurrent Downloader (`DownloadWithOptions` / `pkgdex get -j 4`)**: Parallel HTTP `Range` chunking (`WriteAt`) with `Accept-Ranges` probing, `Content-Range` verification, SHA-256 verification, and transparent single-stream resume/mirror failover.
- **Native RSS 2.0 & Atom 1.0 Feeds**: Pure stdlib `encoding/xml` streaming parser integrated into `FeedSource` with TTL/ETag caching and XML stream validation.
- **Source Health & Release Automation**: Added `CircuitBreaker.Snapshot()` / `Reset()` and `.github/workflows/release.yml` for automated multi-OS binary + Android APK + `SHA256SUMS.txt` GitHub Releases.

## v1.1.3
- Fixed `CircuitBreaker.Save()` regression (`TestCircuitBreakerAndSyncRules` failure): added deterministic `SaveAt(now)` (preserving `Save()` compatibility) and restored `dirty` flag on write errors.
- Security: sandboxed MCP `validate_rules` and `debug_rule` file/directory arguments within `-rules` (blocking `..` and symlink traversal) and capped MCP `limit` (200) and `rows` (20).
- Reliability & integrity in `Download`: parsed full `Content-Range` (`start-end/total`) to reject truncated 206 slices, auto-retried fresh from byte 0 when a stale `.part` causes SHA-256 mismatch, prevented cross-mirror resume onto unverified partial bytes from a failed mirror, and formatted 0-byte downloads as `0 B`.
- Feed & catalog hardening: enforced the 128 MiB gzip-bomb cap in `openDecodedJSONReader` (local `.json.gz` feeds & Android `ValidateCatalog`), upgraded `ValidateCatalog` to O(1)-memory full stream validation (rejecting corrupt `[...` payloads and preserving `repo.name` even when `packages` precedes `repo`), rejected truncated/concatenated local JSON feeds in `StreamSearchFeed`, restored nested-object warnings (`StreamSearchFeedWithWarnings` / `ParseResponseWithWarnings` / `ExecuteDebug`), handled UTF-8 BOM in `feeds.json` and JSON rules, and refreshed validators on HTTP 304.
- Prevented `SyncRules` from clobbering unrelated rules on filename collision (and guarded Windows reserved filenames); avoided circuit-breaker key collisions for unnamed feeds.
- Android hardening: restricted `ACTION_VIEW` links to `http`/`https`/`magnet`, added API 24–28 `SecurityException` fallback for `DownloadManager`, and cleaned up orphaned local catalogs when deleting `feeds.json`.
- Bundled tidy `go.sum` for reproducible offline builds and upgraded CI (`go.sum` presence, `go mod download`, `go mod verify`, and tidy diff gate) and `build.bat`.

## v1.1.2
- Security & correctness: enforced normalized `host:port` matching in `CheckRedirect` and `isTrustedRuleTarget` (blocks cross-port credential leaks).
- Performance & I/O: upgraded `Download` to single-pass streaming SHA-256 (eliminates second full-file disk read), added hex validation, `Content-Range` offset verification, and non-recursive 416 retry; added singleflight in-flight deduplication to `FilterAliveLimit` probes; parallelized two-stage `detail` enrichment with a 3-worker bounded pool; added zero-alloc fast path to `appendUnique`; auto-pruned expired entries in `CircuitBreaker.Save()`.
- Code slim-down: unified rule/feed dispatch in `aggregator.go`, shared raw-field extractors between `parser.go` and `debug.go`, and deduplicated transport/param builders in `runner.go`.

## v1.1.1
- Security fix: restricted second-stage `detail` requests from sending rule headers/env credentials to third-party hosts or HTTPS-to-HTTP downgrades.
- Core slim-down & deduplication: unified HTML/JSON field extractors in `parser.go`, shared `prepareRuleRequest`/`doFetchBody` across search/detail/sync, unified atomic file writes and `ValidateCatalog` in `feed.go`, and centralized `Engine.RunSearch` across CLI, MCP, and Mobile.
- Bug fixes: fixed F-Droid `index-v2.json` when `packages` precedes `repo`, made `pickLocalizedText` deterministic, prevented duplicate rule IDs during `pkgdex sync` via in-place updates, added directory target & Windows filename sanitization to `pkgdex get`, fixed MCP omitted/null `arguments` handling, and sanitized Android `DownloadManager` filenames.

## v1.1.0
- Added two-stage `detail` enrichment in YAML rules (`detail.response_type`, `detail.url_suffix`, `detail.max_items`, `detail.fields`) for both HTML and JSON APIs.
- Added transparent `.json.gz` gzip decompression (with 128 MiB gzip-bomb cap) and constant-memory streaming support for F-Droid `index-v2.json`.
- Added `pkgdex get` (multi-mirror failover, HTTP `Range` resume, automatic SHA-256 verification) and `pkgdex sync` (single rule or JSON manifest sync with pre-write validation).
- Added persisted per-source circuit breaker (3 failures -> 5m cooldown, bypass via `-no-breaker`).
- Added zero-dependency `pkgdex mcp` stdio JSON-RPC 2.0 server (`search_packages`, `validate_rules`, `debug_rule`).
- Bundled ready-to-use `github-releases.yaml` (two-stage) and `fdroid-apps.yaml` rules; updated Android app with `DownloadManager` support and `.json.gz` / F-Droid v2 catalog import.

## v1.0.10
- Fixed Android build scripts (`.github/workflows/android.yml` & `build-apk.bat`): run `go mod tidy` before `gomobile bind` so `go.sum` contains all dependencies, and accept SDK licenses automatically in CI.
- Core engine: added per-run URL deduplication cache in `FilterAliveLimit`, stripped `Authorization`/`Proxy-Authorization`/`Cookie` on cross-host or HTTPS-to-HTTP downgrade redirects, and normalized `SHA256` in `DeduplicateAndRank`.
- Mobile & Android: added `Mobile.CancelSearch()` (search button toggles to Cancel while running, and cancels cleanly on destroy), `Mobile.ValidateCatalog()` (allows importing standalone Hydra/schema=1 catalog `.json` files directly on phone), keyboard auto-hide, duplicate feed URL prevention, and atomic `feeds.json` writes.

## v1.0.9
- Desktop CLI: added `-feeds` support to `pkgdex validate` and `go vet ./...` check to `build.bat`.
- Android build: fixed `android.yml` (`go-version: stable` + explicit `gobind` install) and made `build-apk.bat` backup/restore `go.mod` & `go.sum` so desktop dependencies stay clean.
- Android app: added `Mobile.validateFeeds` with rollback on `.json` import, in-app "添加订阅URL" dialog, multi-link selector (prioritizing direct URIs), first-run-only asset seeding, rotation state preservation, and vector launcher icon.

## v1.0.8
- Added `mobile/` Go bridge (`Version`, `ValidateRules`, `Search`, `DebugRule`) and standalone zero-bloat native Android APK project under `android/` (system DayNight theme, Android 15+ edge-to-edge inset support, SAF `.yaml`/`.json` import with rollback validation).
- Added `build-apk.bat` and `.github/workflows/android.yml` for one-click cloud APK builds.

## v1.0.7
- Fixed `validateJSONStream` regression: tracked container nesting depth so truncated JSON (`io.EOF` with `depth > 0`) and concatenated multi-root JSON documents are rejected before replacing cached feeds.
- Fixed `gofmt` struct comment alignment in `internal/engine/model.go` (`SearchSpec`).
- Added optional UTF-8 BOM skipping in `StreamSearchFeed` and expanded feed cache tests (concatenated JSON and no-cache truncation).

## v1.0.6
- Upgraded remote feed cache verification to O(1)-memory streaming JSON token validation (rejects syntactically corrupt JSON even with valid outer braces).
- Stripped env-expanded sensitive headers on HTTPS-to-HTTP downgrade redirects in addition to cross-host redirects.
- Sanitized control characters (`\t`, `\r`, `\n`) in CLI table output cells and ignored unexpected nested objects in `flexString`.
- Fixed `gofmt` composite literal alignment in `internal/engine/engine_test.go`.

## v1.0.5
- Fixed unescaped quote syntax bug in `cmd/pkgdex/main_test.go` (`ruleYAML`).
- Subcommand `-h`/`--help` now exits with code 0 instead of 2 (`flag.ErrHelp`).
- Emitted explicit warnings when allowed `${ENV}` variables are unset or when library callers pass bare `Options.AllowedEnv` entries without `ruleID:VAR`.
- Validated JSON wildcard `rows.path` against mixed array/object or scalar nodes.
- Aligned `go.mod` with `go mod tidy` (`golang.org/x/text v0.21.0 // indirect`) and added `gofmt` check to CI.

## v1.0.4
- Tightened `-allow-env` to require explicit `ruleID:VAR` scoping (no global env grants).
- Supported multi-node wildcard flattening in JSON `rows.path` (e.g. `groups.*.items`) for both search and debug.
- Switched subcommand `FlagSet` handling to `flag.ContinueOnError` and injected stdout/stderr writers for full CLI testability.
- Clarified error wording when decoded HTML exceeds the 16 MiB UTF-8 cap.
- Added GitHub Actions CI workflow and expanded test suite (real HTTP proxy SSRF `RoundTrip`, CLI `-limit/-check`, `-fail-on-empty`, `-allow-env`, and JSON wildcard rows).

## v1.0.3
- Scoped `${ENV}` headers per rule (`PKGDEX_<RULE_ID>_*`), stripped sensitive headers on cross-host redirects, and preserved Fake-IP TUN compatibility (`198.18.0.0/15`).
- Fixed `StreamSearchFeed` early-stop `break` bug and added flexible JSON field decoding plus boundary truncation checks.
- Added batched `-check` probing (`FilterAliveLimit`), independent `-check-timeout`, and big-number version comparison.
