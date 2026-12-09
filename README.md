# pkgdex

Lightweight, declarative multi-source package & release meta-indexer written in pure Go (Go 1.22+).

## Features

- **Engine/Source Decoupling**: Zero hardcoded sites. Uses external `rules/*.yaml` (live HTML/JSON scraping) and `feeds.json` (static JSON index subscriptions: object `items`, Hydra `downloads`, or root JSON array).
- **Fail-Fast Rule Compiler**: Pre-compiles CSS selector groups (`cascadia.ParseGroup`), RE2 regexes, and 9 pure filters (`trim`, `trim_prefix`, `trim_suffix`, `lower`, `replace`, `regex`, `abs_url`, `date`, `html_unescape`).
- **Security & Network Hygiene**:
  - Connect-time SSRF guard (`net.Dialer.ControlContext`) for direct connections + DNS & legacy numeric IP guard on proxy paths (compatible with local proxies and Fake-IP TUN `198.18.0.0/15`; note that proxy-path DNS checks have an inherent TOCTOU gap because proxies resolve targets independently).
  - Per-rule scoped `${ENV}` expansion: rule `foo-bar` may only read `PKGDEX_FOO_BAR_*` by default; extra vars require explicit `-allow-env ruleID:VAR`. Env-expanded headers are stripped on cross-host redirects and HTTPS-to-HTTP downgrades.
  - Auto HTML charset decoding (`GBK`/`GB18030`/`Shift-JIS` -> UTF-8, 8 MiB raw / 16 MiB decoded cap), controllable retries (`max_retries: 0` disables retries), and `Retry-After` backoff on 408/425/429/500/502/503/504.
- **Constant-Memory Feed Scanner**: Streaming `json.Decoder` with optional UTF-8 BOM skipping, early stop, local TTL + `ETag`/`Last-Modified` 304 cache (64 MiB / 45s sync cap), streaming JSON validation (truncation & trailing data checks), and explicit stale-cache / schema-mismatch warnings.
- **Diagnostics & Link Probing**: `pkgdex debug` traces every field/filter step; `pkgdex search -check` probes in ranked batches with an independent `-check-timeout` before `-limit` truncation, keeps `429/5xx` unknowns, and falls back to `page_url`.

## Rule & Filter Notes

- **Query filtering**: Live YAML rules forward `{{.Query}}` to the upstream site without client-side post-filtering; static JSON feeds perform local substring matching.
- **JSON `rows.path`**: Supports nested paths and wildcards (e.g. `groups.*.items` flattens items across all matched groups).
- **`trim` vs `trim_prefix`/`trim_suffix`**: `trim` uses cutset semantics (`strings.Trim`); use `trim_prefix`/`trim_suffix` for exact substrings.
- **`abs_url`**: Resolves relative URLs, keeps `http://`, `https://`, and `magnet:`, and clears unsafe/malformed values.

## Quick Start

```bash
go test -v ./...
go build -trimpath -ldflags="-s -w -X pkgdex/internal/engine.Version=1.0.8" -o pkgdex ./cmd/pkgdex

./pkgdex version
./pkgdex validate -rules ./rules
./pkgdex debug -rule ./rules/github-repos.yaml -rows 2 "ripgrep"
./pkgdex search -rules ./rules "ripgrep"
./pkgdex search -rules ./rules -check -limit 10 -- "-flag-like-query"
```
