# Changelog

## v1.0.8
- Bundled tidy `go.sum` in the release package for reproducible offline builds, and updated CI (`go mod download` + `go mod verify` + tidy diff gate) and `build.bat` so builds work directly without network `go mod tidy`.
- Emitted explicit non-fatal warnings (instead of silently emptying fields) when nested JSON objects/arrays are encountered in feed `flexString`/`flexStrings` fields (`StreamSearchFeedWithWarnings`, `SearchFeedWithWarnings`) or live JSON rule fields (`ParseResponseWithWarnings`, `ExecuteDebug`).
- Hardened `StreamSearchFeedWithWarnings` to reject truncated or concatenated local JSON feeds (verifying closing delimiters and EOF when not stopped early by `scanCap`), stripped env-expanded headers on cross-port redirects, refreshed validators on HTTP 304, and handled UTF-8 BOM in `feeds.json` and live JSON rules.
- Expanded unit test coverage for UTF-8 BOM feeds/rules, local feed truncation/concatenation, nested JSON object warnings (engine & CLI), cross-host/cross-port/HTTPS-downgrade redirect header stripping, and `parseFlexibleFlags` edge cases.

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
