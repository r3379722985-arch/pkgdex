# Changelog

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
