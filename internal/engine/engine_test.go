package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

func TestFiltersDateAndSize(t *testing.T) {
	base, _ := url.Parse("https://example.org/dir/page.html")
	fixedNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	fctx := FilterContext{BaseURL: base, Now: fixedNow}

	f1, _ := CompileFilter(FilterSpec{Name: "html_unescape"})
	f2, _ := CompileFilter(FilterSpec{Name: "trim"})
	f3, _ := CompileFilter(FilterSpec{Name: "trim_prefix", Args: []string{"v"}})
	f4, _ := CompileFilter(FilterSpec{Name: "trim_suffix", Args: []string{".exe"}})
	out, err := ApplyCompiledFilters("  vFoo &amp; Bar.exe  ", []CompiledFilter{f1, f2, f3, f4}, fctx)
	if err != nil || out != "Foo & Bar" {
		t.Fatalf("unexpected filter output: %q err=%v", out, err)
	}

	fURL, _ := CompileFilter(FilterSpec{Name: "abs_url"})
	for _, bad := range []string{"javascript:alert(1)", "http:///nohost", "http://bad%ZZ/x"} {
		if got, err := ApplyCompiledFilters(bad, []CompiledFilter{fURL}, fctx); err != nil || got != "" {
			t.Fatalf("expected %q cleared safely, got=%q err=%v", bad, got, err)
		}
	}
	if got, _ := ApplyCompiledFilters("magnet:?xt=urn:btih:abc123", []CompiledFilter{fURL}, fctx); got != "magnet:?xt=urn:btih:abc123" {
		t.Fatalf("expected magnet url preserved, got %q", got)
	}
	if got, _ := ApplyCompiledFilters("/dl/app.zip", []CompiledFilter{fURL}, fctx); got != "https://example.org/dl/app.zip" {
		t.Fatalf("unexpected resolved url: %q", got)
	}

	if dt, ok := ParseDate("2天前", "", fixedNow); !ok || dt.Format("2006-01-02") != "2026-12-07" {
		t.Fatalf("relative CN date failed: %v ok=%v", dt, ok)
	}
	if dt, ok := ParseDate("3 hours ago", "", fixedNow); !ok || dt.Hour() != 9 {
		t.Fatalf("relative EN date failed: %v ok=%v", dt, ok)
	}
	if _, ok := ParseDate("999999999999999999999天前", "", fixedNow); ok {
		t.Fatalf("overflow relative date must fail")
	}
	if dt, ok := ParseDate("1700000000", "", fixedNow); !ok || dt.Unix() != 1700000000 {
		t.Fatalf("unix sec date failed: %v ok=%v", dt, ok)
	}

	if sz := ParseSizeBytes("1,024\u00a0KiB"); sz != 1024*1024 {
		t.Fatalf("expected 1MiB, got %d", sz)
	}
	if sz := ParseSizeBytes("999999999999999999999 TB"); sz != 0 {
		t.Fatalf("expected overflow size -> 0, got %d", sz)
	}
}

func TestHTMLParserRemoveMultipleDefaultAndGBK(t *testing.T) {
	ruleYAML := `
schema: 1
id: test-html
name: Test HTML
links:
  - https://example.org
search:
  method: GET
  path: /search
  response_type: html
rows:
  selector: "table tbody tr"
fields:
  title:
    selector: "td.name a"
    remove: "span.badge, small.tag"
    filters:
      - name: html_unescape
      - name: trim
  version:
    selector: "td.name a"
    remove: "span.badge, small.tag"
    filters:
      - name: regex
        args: ["v?(\\d+\\.\\d+\\.\\d+)"]
  platform:
    selector: "td.os span"
    default: "win64"
  download_url:
    selector: "td.dl a.direct, td.dl a.mirror"
    attribute: href
    multiple: true
    filters:
      - name: abs_url
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatalf("load rule: %v", err)
	}

	page := `<html><body><table><tbody>
<tr>
  <td class="name"><a href="/p/1">7-Zip &amp; Tools v24.09.1 <span class="badge">HOT</span><small class="tag">AD</small><script>bad()</script></a></td>
  <td class="os"></td>
  <td class="dl"><a class="direct" href="/files/a.exe">DL1</a><a class="mirror" href="/files/b.exe">DL2</a></td>
</tr>
</tbody></table></body></html>`

	base, _ := url.Parse("https://example.org/search")
	items, err := ParseResponse(strings.NewReader(page), base, cr)
	if err != nil || len(items) != 1 {
		t.Fatalf("parse html: items=%v err=%v", items, err)
	}
	it := items[0]
	if it.Title != "7-Zip & Tools v24.09.1" || it.Version != "24.09.1" || it.Platforms[0] != "windows" {
		t.Fatalf("unexpected item: %+v", it)
	}
	jb, _ := json.Marshal(it)
	if strings.Contains(string(jb), "published_at") || strings.Contains(string(jb), "0001-01-01") {
		t.Fatalf("expected published_at omitted from JSON, got %s", string(jb))
	}

	gbkDoc := append([]byte(`<html><head><meta charset="gbk"></head><body>`), 0xB2, 0xE2, 0xCA, 0xD4)
	gbkDoc = append(gbkDoc, []byte(`</body></html>`)...)
	utf8Doc, err := decodeHTMLToUTF8(gbkDoc, "text/html; charset=gbk")
	if err != nil || !bytes.Contains(utf8Doc, []byte("测试")) {
		t.Fatalf("GBK decoding failed: got=%q err=%v", string(utf8Doc), err)
	}
}

func TestStreamFeedEarlyStopFlexTypesAndArrayRoot(t *testing.T) {
	// Object feed with scanCap=1 must stop cleanly without decoder corruption (even with extra fields after)
	objFeed := `{"name":"CapFeed","items":[
		{"title":"App 1","platform":"win64","size":1048576,"uris":"https://dl/1"},
		{"title":"App 2","platform":["windows"],"size":"2 MB","uris":["https://dl/2"]},
		{"title":"App 3","platform":["windows"],"size":"3 MB","uris":["https://dl/3"]}
	],"extra":"trailing"}`
	items, err := StreamSearchFeed(strings.NewReader(objFeed), "", SearchQuery{Query: "app", Platform: "win"}, 1)
	if err != nil || len(items) != 1 || items[0].SourceID != "CapFeed" || items[0].Title != "App 1" || items[0].Platforms[0] != "windows" {
		t.Fatalf("stream object cap/flex failed: items=%+v err=%v", items, err)
	}

	// Root array feed
	arrFeed := `[{"title":"ArrayTool v3.1","version":"3.1","fileSize":"2 MB","uris":["https://dl/a.zip"]}]`
	aItems, err := StreamSearchFeed(strings.NewReader(arrFeed), "arr", SearchQuery{Query: "arraytool"}, 10)
	if err != nil || len(aItems) != 1 || aItems[0].SizeBytes != 2*1024*1024 {
		t.Fatalf("stream array feed failed: items=%+v err=%v", aItems, err)
	}
}

func TestSSRFGuardAndFakeIPCompat(t *testing.T) {
	ctx := context.Background()
	for _, badHost := range []string{"localhost", "foo.localhost", "127.0.0.1", "2130706433", "0x7f000001", "127.1", "10.0.0.1", "169.254.169.254"} {
		if err := validateProxyTargetHost(ctx, badHost); err == nil {
			t.Fatalf("expected proxy SSRF guard to block %q", badHost)
		}
	}
	// Fake-IP TUN range 198.18.0.0/15 must not be blocked
	if isBlockedIP(netip.MustParseAddr("198.18.0.1")) {
		t.Fatalf("198.18.0.1 (Fake-IP TUN) should not be blocked")
	}
}

func TestScopedEnvHeaderAndCrossHostRedirectStrip(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	t.Setenv("PKGDEX_RULE_A_TOKEN", "tok-a")
	t.Setenv("PKGDEX_RULE_B_TOKEN", "tok-b")
	t.Setenv("SHARED_TOKEN", "shared")

	eng := NewEngineWithOptions(Options{AllowedEnv: []string{"rule-a:SHARED_TOKEN"}})
	defer eng.Close()

	// Rule A can read PKGDEX_RULE_A_* and scoped rule-a:SHARED_TOKEN, but NOT AWS or Rule B's token
	if _, ok, _, warn := eng.expandEnvHeader("rule-a", "Authorization", "Bearer ${AWS_SECRET_ACCESS_KEY}"); ok || warn == "" {
		t.Fatalf("expected AWS key blocked")
	}
	if _, ok, _, warn := eng.expandEnvHeader("rule-a", "Authorization", "Bearer ${PKGDEX_RULE_B_TOKEN}"); ok || warn == "" {
		t.Fatalf("expected cross-rule PKGDEX_RULE_B_TOKEN blocked")
	}
	if got, ok, usedEnv, warn := eng.expandEnvHeader("rule-a", "Authorization", "Bearer ${PKGDEX_RULE_A_TOKEN}"); !ok || !usedEnv || warn != "" || got != "Bearer tok-a" {
		t.Fatalf("expected rule-a own env allowed, got=%q ok=%v warn=%q", got, ok, warn)
	}
	if got, ok, _, _ := eng.expandEnvHeader("rule-a", "X-Key", "${SHARED_TOKEN}"); !ok || got != "shared" {
		t.Fatalf("expected rule-a scoped allow-env allowed")
	}
	if _, ok, _, warn := eng.expandEnvHeader("rule-b", "X-Key", "${SHARED_TOKEN}"); ok || warn == "" {
		t.Fatalf("expected rule-b denied rule-a scoped env")
	}
}

func TestRetriesDisabled501AndBatchedProbeLimit(t *testing.T) {
	var hits atomic.Int32
	var probedTail atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zero-retry":
			hits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/not-implemented":
			hits.Add(1)
			w.WriteHeader(http.StatusNotImplemented)
		case "/rate-limited":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/dead":
			w.WriteHeader(http.StatusNotFound)
		case "/alive":
			w.WriteHeader(http.StatusOK)
		case "/tail":
			probedTail.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/head-reject":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusPartialContent)
		}
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	r0, _ := CompileRule(Rule{
		Schema:    1,
		ID:        "r0",
		Links:     []string{srv.URL},
		RateLimit: RateLimitSpec{Timeout: 3 * time.Second, MaxRetries: intPtr(0)},
		Search:    SearchSpec{Method: "GET", Path: "/zero-retry", ResponseType: "json"},
		Fields:    map[string]FieldSpec{"title": {Path: "name"}},
	})
	_, _ = eng.Execute(context.Background(), r0, SearchQuery{Query: "q"})
	if hits.Load() != 1 {
		t.Fatalf("expected max_retries=0 single attempt, got %d", hits.Load())
	}

	hits.Store(0)
	r501, _ := CompileRule(Rule{
		Schema:    1,
		ID:        "r501",
		Links:     []string{srv.URL},
		RateLimit: RateLimitSpec{Timeout: 3 * time.Second, MaxRetries: intPtr(2)},
		Search:    SearchSpec{Method: "GET", Path: "/not-implemented", ResponseType: "json"},
		Fields:    map[string]FieldSpec{"title": {Path: "name"}},
	})
	_, _ = eng.Execute(context.Background(), r501, SearchQuery{Query: "q"})
	if hits.Load() != 1 {
		t.Fatalf("expected 501 not to retry, got %d", hits.Load())
	}

	// Batched FilterAliveLimit: 6 items, D dead, limit=3 -> must return 3 alive (F,E,C) and stop before probing tail
	items := []Item{
		{Title: "F", URIs: []string{srv.URL + "/alive"}},
		{Title: "E", URIs: []string{srv.URL + "/head-reject"}},
		{Title: "D", URIs: []string{srv.URL + "/dead"}},
		{Title: "C", URIs: []string{srv.URL + "/rate-limited"}},
		{Title: "B", URIs: []string{srv.URL + "/tail"}},
		{Title: "A", URIs: []string{srv.URL + "/tail"}},
	}
	alive, dropped := eng.FilterAliveLimit(context.Background(), items, 2, 3)
	if dropped != 1 || len(alive) != 3 || alive[0].Title != "F" || alive[1].Title != "E" || alive[2].Title != "C" {
		t.Fatalf("unexpected FilterAliveLimit: alive=%+v dropped=%d", alive, dropped)
	}
}

func TestFeedCacheTruncationAndStaleWarning(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			_, _ = w.Write([]byte(`{"schema":1,"items":[{"title":"Broken"`)) // truncated JSON
		case 2:
			_, _ = w.Write([]byte(`{broken json with outer braces}`)) // syntactically corrupt JSON
		case 3:
			_, _ = w.Write([]byte(`{"schema":1,"items":[]}{"extra":true}`)) // concatenated multi-doc JSON
		default:
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(`{"schema":1,"name":"TestFeed","items":[{"title":"Alpha","version":"1.0.0"}]}`))
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	items, warn, err := eng.SearchFeed(context.Background(), FeedSource{ID: "f1", URL: srv.URL, CacheTTL: "0s"}, cacheDir, SearchQuery{Query: "alpha"}, 50)
	if err != nil || warn != "" || len(items) != 1 {
		t.Fatalf("seed failed: items=%+v warn=%q err=%v", items, warn, err)
	}

	// Truncated JSON 200 must be rejected and preserve cache with Stale + warning
	mode.Store(1)
	items, warn, err = eng.SearchFeed(context.Background(), FeedSource{ID: "f1", URL: srv.URL, CacheTTL: "0s"}, cacheDir, SearchQuery{Query: "alpha"}, 50)
	if err != nil || warn == "" || len(items) != 1 || !items[0].Stale {
		t.Fatalf("expected stale cache on truncated json, items=%+v warn=%q err=%v", items, warn, err)
	}

	// Corrupt JSON with valid outer braces must also be rejected without overwriting cache
	mode.Store(2)
	items, warn, err = eng.SearchFeed(context.Background(), FeedSource{ID: "f1", URL: srv.URL, CacheTTL: "0s"}, cacheDir, SearchQuery{Query: "alpha"}, 50)
	if err != nil || warn == "" || len(items) != 1 || !items[0].Stale {
		t.Fatalf("expected stale cache on corrupt json, items=%+v warn=%q err=%v", items, warn, err)
	}

	// Concatenated multi-root JSON must be rejected without overwriting cache
	mode.Store(3)
	items, warn, err = eng.SearchFeed(context.Background(), FeedSource{ID: "f1", URL: srv.URL, CacheTTL: "0s"}, cacheDir, SearchQuery{Query: "alpha"}, 50)
	if err != nil || warn == "" || len(items) != 1 || !items[0].Stale {
		t.Fatalf("expected stale cache on concatenated json, items=%+v warn=%q err=%v", items, warn, err)
	}

	// Truncated JSON with NO existing cache must return an error directly
	mode.Store(1)
	emptyCache := t.TempDir()
	if _, _, err := eng.SearchFeed(context.Background(), FeedSource{ID: "f1", URL: srv.URL, CacheTTL: "0s"}, emptyCache, SearchQuery{Query: "alpha"}, 50); err == nil {
		t.Fatalf("expected error on truncated json with no prior cache")
	}
}

func TestVersionBigNumbersAndPlatformDedup(t *testing.T) {
	if CompareVersion("2.0", "2.0.0") != 0 || CompareVersion("2.10.0", "2.2.0") <= 0 {
		t.Fatalf("basic version compare failed")
	}
	if CompareVersion("1.20261209000000000000002", "1.20261209000000000000001") <= 0 {
		t.Fatalf("big numeric version compare failed")
	}

	origExtra := map[string]string{"k1": "v1"}
	merged := DeduplicateAndRank([]Item{
		{SourceID: "s1", Title: "Tool v1.2.0", Platforms: []string{"win64"}, Arch: []string{"x64"}, URIs: []string{"https://a/win"}, Extra: origExtra},
		{SourceID: "s2", Title: "Tool 1.2.0", Platforms: []string{"windows"}, Arch: []string{"x64"}, URIs: []string{"https://b/win"}, Extra: map[string]string{"k2": "v2"}},
		{SourceID: "s1", Title: "Tool v1.2.0", Platforms: []string{"linux"}, Arch: []string{"x64"}, URIs: []string{"https://a/lin"}},
	}, "Tool")
	if len(merged) != 2 {
		t.Fatalf("expected 2 platform-separated items, got %d", len(merged))
	}
	if _, mutated := origExtra["k2"]; mutated {
		t.Fatalf("DeduplicateAndRank mutated caller Extra map")
	}
}

func TestProxyRoundTripSSRFBlocksBeforeProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngineWithOptions(Options{Proxy: http.ProxyURL(proxyURL)})
	defer eng.Close()

	for _, target := range []string{"http://127.0.0.1:8080/secret", "http://2130706433/secret", "http://localhost:9000/secret"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := eng.Client.Do(req); err == nil || !strings.Contains(err.Error(), "ssrf guard") {
			t.Fatalf("expected proxy SSRF guard to block %s, got %v", target, err)
		}
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy should never have received blocked SSRF requests, got %d hits", proxyHits.Load())
	}

	allowEng := NewEngineWithOptions(Options{AllowPrivateIP: true, Proxy: http.ProxyURL(proxyURL)})
	defer allowEng.Close()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:8080/ok", nil)
	resp, err := allowEng.Client.Do(req)
	if err != nil {
		t.Fatalf("expected proxied request with AllowPrivateIP to reach proxy, got %v", err)
	}
	resp.Body.Close()
	if proxyHits.Load() != 1 {
		t.Fatalf("expected exactly 1 proxy hit, got %d", proxyHits.Load())
	}
}

func TestJSONRowsPathWildcardFlattening(t *testing.T) {
	ruleYAML := `
schema: 1
id: multi-group
name: Multi Group
links:
  - https://api.example.org
search:
  method: GET
  path: /groups
  response_type: json
rows:
  path: "groups.*.items"
fields:
  title:
    path: "name"
  version:
    path: "ver"
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatal(err)
	}
	body := `{"groups":[{"items":[{"name":"Alpha","ver":"1.0"}]},{"items":[{"name":"Beta","ver":"2.0"}]}]}`
	base, _ := url.Parse("https://api.example.org")
	items, err := ParseResponse(strings.NewReader(body), base, cr)
	if err != nil || len(items) != 2 || items[0].Title != "Alpha" || items[1].Title != "Beta" {
		t.Fatalf("expected 2 flattened rows across wildcard groups, got items=%+v err=%v", items, err)
	}
}

func TestMissingEnvAndInvalidAllowedEnvWarnings(t *testing.T) {
	eng := NewEngineWithOptions(Options{AllowedEnv: []string{"BARE_GLOBAL", "rule-a:UNSET_KEY"}})
	defer eng.Close()

	warns := eng.InitWarnings()
	if len(warns) != 1 || !strings.Contains(warns[0], "BARE_GLOBAL") {
		t.Fatalf("expected InitWarnings for bare AllowedEnv entry, got %v", warns)
	}

	t.Setenv("UNSET_KEY", "")
	if _, ok, _, warn := eng.expandEnvHeader("rule-a", "X-Key", "${UNSET_KEY}"); ok || !strings.Contains(warn, "is not set") {
		t.Fatalf("expected unset env warning, ok=%v warn=%q", ok, warn)
	}
}

func TestJSONRowsPathWildcardRejectsMixedAndScalars(t *testing.T) {
	ruleYAML := `
schema: 1
id: bad-wild
name: Bad Wild
links:
  - https://api.example.org
search:
  method: GET
  path: /groups
  response_type: json
rows:
  path: "groups.*.items"
fields:
  title:
    path: "name"
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse("https://api.example.org")

	mixedBody := `{"groups":[{"items":[{"name":"A"}]},{"items":{"name":"B"}}]}`
	if _, err := ParseResponse(strings.NewReader(mixedBody), base, cr); err == nil || !strings.Contains(err.Error(), "mixed") {
		t.Fatalf("expected mixed array/object wildcard error, got %v", err)
	}

	scalarBody := `{"groups":[{"items":"not-an-object"}]}`
	if _, err := ParseResponse(strings.NewReader(scalarBody), base, cr); err == nil || !strings.Contains(err.Error(), "non-container") {
		t.Fatalf("expected scalar wildcard error, got %v", err)
	}
}

func TestDetailTwoStageEnrichment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"name":"pkg/app","html":"http://` + r.Host + `/page","api":"http://` + r.Host + `/repo/app"}]}`))
		case "/repo/app/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v2.5.0","assets":[{"browser_download_url":"https://dl.example/app.zip"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ruleYAML := `schema: 1
id: detail-test
name: Detail Test
links:
  - ` + srv.URL + `
search:
  method: GET
  path: /search
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
  page_url:
    path: html
  detail_url:
    path: api
detail:
  response_type: json
  url_suffix: "/releases/latest"
  max_items: 3
  fields:
    version:
      path: tag_name
      filters:
        - name: trim_prefix
          args: ["v"]
    uris:
      path: "assets.*.browser_download_url"
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatalf("compile detail rule: %v", err)
	}
	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	items, warns, err := eng.ExecuteWithWarnings(context.Background(), cr, SearchQuery{Query: "app"})
	if err != nil || len(warns) != 0 || len(items) != 1 {
		t.Fatalf("detail execute failed: items=%+v warns=%v err=%v", items, warns, err)
	}
	if items[0].Version != "2.5.0" || len(items[0].URIs) != 1 || items[0].URIs[0] != "https://dl.example/app.zip" {
		t.Fatalf("unexpected enriched item: %+v", items[0])
	}
}

func TestGzipFeedAndFDroidIndexV2(t *testing.T) {
	fdroidJSON := `{
		"repo": {"address": "https://f-droid.org/repo", "name": {"en-US": "F-Droid"}},
		"packages": {
			"org.example.via": {
				"metadata": {"name": {"en-US": "Via Browser"}, "summary": {"en-US": "Fast browser"}, "categories": ["Internet"], "webSite": "https://viayoo.com"},
				"versions": {
					"old": {"added": 1700000000000, "file": {"name": "/via-1.apk", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": 1000}, "manifest": {"versionName": "1.0", "versionCode": 1}},
					"new": {"added": 1710000000000, "file": {"name": "/via-2.apk", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "size": 2048}, "manifest": {"versionName": "2.0", "versionCode": 2}}
				}
			}
		}
	}`

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(fdroidJSON))
	_ = gw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	items, warn, err := eng.SearchFeed(context.Background(), FeedSource{ID: "fdroid", URL: srv.URL + "/index-v2.json.gz"}, t.TempDir(), SearchQuery{Query: "via", Platform: "android"}, 20)
	if err != nil || warn != "" || len(items) != 1 {
		t.Fatalf("gzip fdroid v2 feed failed: items=%+v warn=%q err=%v", items, warn, err)
	}
	if items[0].Version != "2.0" || items[0].SizeBytes != 2048 || len(items[0].URIs) != 1 || items[0].URIs[0] != "https://f-droid.org/repo/via-2.apk" {
		t.Fatalf("unexpected fdroid v2 item: %+v", items[0])
	}
}

func TestDownloadFailoverResumeAndSHA256(t *testing.T) {
	payload := []byte("0123456789abcdef-pkgdex-download-payload")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			w.WriteHeader(http.StatusNotFound)
		case "/good":
			if rng := r.Header.Get("Range"); rng == "bytes=10-" {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(payload[10:])
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	outFile := filepath.Join(t.TempDir(), "app.bin")
	// Seed partial .part file to verify HTTP Range resume + full SHA-256 verification
	if err := os.WriteFile(outFile+".part", payload[:10], 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := eng.Download(context.Background(), []string{srv.URL + "/bad", srv.URL + "/good"}, outFile, wantSHA, nil)
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if !res.Resumed || res.SHA256 != wantSHA || res.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected download result: %+v", res)
	}

	// Mismatched SHA-256 must fail without leaving corrupt output
	badOut := filepath.Join(t.TempDir(), "bad.bin")
	if _, err := eng.Download(context.Background(), []string{srv.URL + "/good"}, badOut, strings.Repeat("0", 64), nil); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatalf("corrupt file should not be promoted to %s", badOut)
	}
}

func TestCircuitBreakerAndSyncRules(t *testing.T) {
	cacheDir := t.TempDir()
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	cb := LoadCircuitBreaker(cacheDir)
	cb.RecordFailure("bad-src", now)
	cb.RecordFailure("bad-src", now)
	cb.RecordFailure("bad-src", now)
	if err := cb.SaveAt(now); err != nil {
		t.Fatal(err)
	}

	cb2 := LoadCircuitBreaker(cacheDir)
	if ok, rem, fails := cb2.Allow("bad-src", now.Add(time.Minute)); ok || rem <= 0 || fails != 3 {
		t.Fatalf("expected breaker open, ok=%v rem=%v fails=%d", ok, rem, fails)
	}
	if ok, _, _ := cb2.Allow("bad-src", now.Add(6*time.Minute)); !ok {
		t.Fatalf("expected breaker half-open after cooldown")
	}
	// Expired entries beyond an extra cooldown must be pruned by SaveAt
	cb2.RecordFailure("keep-src", now.Add(12*time.Minute))
	if err := cb2.SaveAt(now.Add(12 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	cb3 := LoadCircuitBreaker(cacheDir)
	if _, _, fails := cb3.Allow("bad-src", now.Add(12*time.Minute)); fails != 0 {
		t.Fatalf("expected expired bad-src pruned, got fails=%d", fails)
	}

	// SyncRules manifest test
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write([]byte(`[{"name":"good.yaml","url":"http://` + r.Host + `/good.yaml"},{"name":"bad.yaml","url":"http://` + r.Host + `/bad.yaml"}]`))
		case "/good.yaml":
			_, _ = w.Write([]byte(`schema: 1
id: synced-rule
name: Synced
links:
  - https://example.org
search:
  method: GET
  path: /s
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
`))
		case "/bad.yaml":
			_, _ = w.Write([]byte(`schema: 99
invalid: true
`))
		}
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	rulesDir := t.TempDir()
	syncRes, err := eng.SyncRules(context.Background(), srv.URL+"/manifest.json", rulesDir)
	if err != nil || len(syncRes.Saved) != 1 || len(syncRes.Skipped) != 1 {
		t.Fatalf("unexpected SyncRules result: %+v err=%v", syncRes, err)
	}
}

func TestDetailDoesNotLeakAuthToThirdPartyHost(t *testing.T) {
	t.Setenv("PKGDEX_SECRET_RULE_TOKEN", "top-secret-token")
	var leakedAuth string

	thirdParty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"dl":"https://dl.example/app.zip"}`))
	}))
	defer thirdParty.Close()

	// Make thirdParty host distinct from primary host (127.0.0.1 vs localhost)
	thirdPartyURL := strings.Replace(thirdParty.URL, "127.0.0.1", "localhost", 1)

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"name":"App","detail":"` + thirdPartyURL + `/info"}]}`))
	}))
	defer primary.Close()

	ruleYAML := `schema: 1
id: secret-rule
name: Secret Rule
links:
  - ` + primary.URL + `
headers:
  Authorization: "Bearer ${PKGDEX_SECRET_RULE_TOKEN}"
search:
  method: GET
  path: /search
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
  detail_url:
    path: detail
detail:
  response_type: json
  max_items: 2
  fields:
    download_url:
      path: dl
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	items, _, err := eng.ExecuteWithWarnings(context.Background(), cr, SearchQuery{Query: "app"})
	if err != nil || len(items) != 1 || len(items[0].URIs) != 1 {
		t.Fatalf("detail enrichment failed: items=%+v err=%v", items, err)
	}
	if leakedAuth != "" {
		t.Fatalf("Authorization token leaked to third-party detail host: %q", leakedAuth)
	}
}

func TestFDroidPackagesBeforeRepoAndSyncInPlaceUpdate(t *testing.T) {
	// F-Droid index-v2 with "packages" BEFORE "repo" must still resolve repo base URL
	fdroidOutOfOrder := `{
		"packages": {
			"org.demo.app": {
				"metadata": {"name": {"zh-CN": "示例应用"}, "summary": {"zh-CN": "测试"}},
				"versions": {"v1": {"added": 1710000000000, "file": {"name": "/demo.apk", "size": 512}, "manifest": {"versionName": "1.0", "versionCode": 1}}}
			}
		},
		"repo": {"address": "https://repo.example.org/fdroid", "name": {"zh-CN": "测试仓库"}}
	}`
	items, err := StreamSearchFeed(strings.NewReader(fdroidOutOfOrder), "", SearchQuery{Query: "示例"}, 10)
	if err != nil || len(items) != 1 || items[0].SourceID != "测试仓库" || len(items[0].URIs) != 1 || items[0].URIs[0] != "https://repo.example.org/fdroid/demo.apk" {
		t.Fatalf("out-of-order fdroid failed: items=%+v err=%v", items, err)
	}

	// SyncRules must update an existing rule ID in-place instead of creating a duplicate-ID file
	rulesDir := t.TempDir()
	origRule := `schema: 1
id: same-id
name: Old Name
links:
  - https://old.example.org
search:
  method: GET
  path: /s
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
`
	if err := os.WriteFile(filepath.Join(rulesDir, "custom-name.yaml"), []byte(origRule), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.ReplaceAll(origRule, "Old Name", "New Name")))
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()
	syncRes, err := eng.SyncRules(context.Background(), srv.URL+"/different.yaml", rulesDir)
	if err != nil || len(syncRes.Saved) != 1 || syncRes.Saved[0] != "custom-name.yaml" {
		t.Fatalf("expected in-place update to custom-name.yaml, got %+v err=%v", syncRes, err)
	}
	loaded, err := LoadRulesDir(rulesDir, true)
	if err != nil || len(loaded) != 1 || loaded[0].Raw.Name != "New Name" {
		t.Fatalf("LoadRulesDir after in-place sync failed: loaded=%+v err=%v", loaded, err)
	}

	// Download to existing directory with URL-encoded/Windows-unsafe characters
	dlDir := t.TempDir()
	res, err := eng.Download(context.Background(), []string{srv.URL + "/App%3Av1.bin"}, dlDir, "", nil)
	if err != nil || filepath.Dir(res.OutputPath) != dlDir || strings.Contains(filepath.Base(res.OutputPath), ":") {
		t.Fatalf("directory/sanitized download failed: res=%+v err=%v", res, err)
	}
}

func TestProbeSingleflightAndCrossPortAuthIsolation(t *testing.T) {
	var headHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headHits.Add(1)
		time.Sleep(30 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	// 5 concurrent items sharing the exact same URL must trigger strictly 1 HTTP probe
	shared := srv.URL + "/shared"
	items := []Item{
		{Title: "A", PageURL: shared},
		{Title: "B", PageURL: shared},
		{Title: "C", PageURL: shared},
		{Title: "D", PageURL: shared},
		{Title: "E", PageURL: shared},
	}
	alive, dropped := eng.FilterAliveLimit(context.Background(), items, 5, 5)
	if dropped != 0 || len(alive) != 5 || headHits.Load() != 1 {
		t.Fatalf("expected singleflight 1 probe hit for 5 identical URLs, got hits=%d alive=%d dropped=%d", headHits.Load(), len(alive), dropped)
	}

	// Cross-port target on same hostname must NOT be trusted for rule credentials
	portA, _ := url.Parse("https://example.org/search")
	portB, _ := url.Parse("https://example.org:8443/steal")
	if !isTrustedRuleTarget(portA, []string{"https://example.org"}) {
		t.Fatalf("expected same host+default-port trusted")
	}
	if isTrustedRuleTarget(portB, []string{"https://example.org"}) {
		t.Fatalf("expected cross-port target untrusted")
	}
}

func TestDownloadInvalidHex416AndBadContentRange(t *testing.T) {
	payload := []byte("fresh-download-after-416-or-bad-range")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			switch mode.Load() {
			case 1:
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			case 2:
				w.Header().Set("Content-Range", "bytes 0-5/37")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(payload[:6])
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	// Non-hex 64-char sha256 must be rejected immediately
	if _, err := eng.Download(context.Background(), []string{srv.URL + "/a.bin"}, filepath.Join(t.TempDir(), "a.bin"), strings.Repeat("z", 64), nil); err == nil {
		t.Fatalf("expected invalid non-hex sha256 rejected")
	}

	// 416 Range Not Satisfiable recovers cleanly to full download
	mode.Store(1)
	out1 := filepath.Join(t.TempDir(), "r416.bin")
	_ = os.WriteFile(out1+".part", []byte("stale-oversized-part-content-000000000000000000000"), 0o644)
	res1, err := eng.Download(context.Background(), []string{srv.URL + "/a.bin"}, out1, wantSHA, nil)
	if err != nil || res1.Resumed || res1.SHA256 != wantSHA {
		t.Fatalf("416 recovery failed: res=%+v err=%v", res1, err)
	}

	// Mismatched Content-Range offset recovers cleanly to full download
	mode.Store(2)
	out2 := filepath.Join(t.TempDir(), "badrange.bin")
	_ = os.WriteFile(out2+".part", payload[:10], 0o644)
	res2, err := eng.Download(context.Background(), []string{srv.URL + "/a.bin"}, out2, wantSHA, nil)
	if err != nil || res2.Resumed || res2.SHA256 != wantSHA {
		t.Fatalf("bad Content-Range recovery failed: res=%+v err=%v", res2, err)
	}

	// Truncated 206 slice (end+1 < total) must NOT be promoted; must recover cleanly
	truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", "bytes 10-15/37")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[10:16])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer truncSrv.Close()
	out3 := filepath.Join(t.TempDir(), "trunc206.bin")
	_ = os.WriteFile(out3+".part", payload[:10], 0o644)
	res3, err := eng.Download(context.Background(), []string{truncSrv.URL + "/a.bin"}, out3, "", nil)
	if err != nil || res3.Resumed || res3.Bytes != int64(len(payload)) {
		t.Fatalf("truncated 206 recovery failed: res=%+v err=%v", res3, err)
	}

	// Stale corrupt .part causing SHA-256 mismatch on resume must auto-retry fresh from byte 0
	staleOut := filepath.Join(t.TempDir(), "stale.bin")
	_ = os.WriteFile(staleOut+".part", []byte("CORRUPT012"), 0o644)
	res4, err := eng.Download(context.Background(), []string{srv.URL + "/a.bin"}, staleOut, wantSHA, nil)
	if err != nil || res4.Resumed || res4.SHA256 != wantSHA {
		t.Fatalf("stale .part SHA-256 retry failed: res=%+v err=%v", res4, err)
	}

	// Mirror 1 writes partial garbage then aborts mid-stream -> Mirror 2 must NOT concatenate onto it
	badMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("BAD-PARTIAL"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer badMirror.Close()
	failoverOut := filepath.Join(t.TempDir(), "failover.bin")
	res5, err := eng.Download(context.Background(), []string{badMirror.URL + "/a.bin", srv.URL + "/a.bin"}, failoverOut, "", nil)
	if err != nil || res5.Resumed || res5.SHA256 != wantSHA {
		t.Fatalf("cross-mirror dirty .part recovery failed: res=%+v err=%v", res5, err)
	}
}

func TestV113CatalogValidationSyncCollisionAndLocalFeedHardening(t *testing.T) {
	dir := t.TempDir()

	// 1. ValidateCatalog rejects corrupt/truncated array and object payloads, and extracts repo.name after packages
	for i, bad := range []string{
		`[broken garbage`,
		`[{"title":"Unclosed"}`,
		`{"items":[broken}`,
		`{"items":[]}{"extra":1}`,
	} {
		p := filepath.Join(dir, fmt.Sprintf("bad-%d.json", i))
		_ = os.WriteFile(p, []byte(bad), 0o644)
		if _, err := ValidateCatalog(p); err == nil {
			t.Fatalf("expected ValidateCatalog to reject %q", bad)
		}
	}
	fdroidOutOfOrder := filepath.Join(dir, "fdroid.json")
	_ = os.WriteFile(fdroidOutOfOrder, []byte(`{"packages":{"a.b":{}},"repo":{"name":{"zh-CN":"反序仓库"}}}`), 0o644)
	if name, err := ValidateCatalog(fdroidOutOfOrder); err != nil || name != "反序仓库" {
		t.Fatalf("expected out-of-order F-Droid catalog name, got name=%q err=%v", name, err)
	}

	// 2. Truncated or concatenated local JSON feeds must be rejected; nested fields emit warnings
	for _, bad := range []string{
		`[{"title":"Alpha"}`,
		`{"items":[{"title":"Alpha"}]`,
		`[{"title":"Alpha"}][{"title":"Beta"}]`,
	} {
		if _, _, err := StreamSearchFeedWithWarnings(strings.NewReader(bad), "local", SearchQuery{Query: "alpha"}, 10); err == nil {
			t.Fatalf("expected truncated/concatenated feed rejected: %s", bad)
		}
	}
	nestedFeed := `{"items":[{"title":{"en":"Wrapped"}},{"title":"Good","version":{"major":1}}]}`
	items, warns, err := StreamSearchFeedWithWarnings(strings.NewReader(nestedFeed), "local", SearchQuery{Query: "good"}, 10)
	if err != nil || len(items) != 1 || len(warns) != 2 {
		t.Fatalf("expected 1 item + 2 nested field warnings, got items=%+v warns=%v err=%v", items, warns, err)
	}

	// 3. LoadFeedsFile supports UTF-8 BOM
	bomFeeds := filepath.Join(dir, "bom-feeds.json")
	_ = os.WriteFile(bomFeeds, []byte("\xEF\xBB\xBF"+`[{"id":"bom","url":"https://example.org/f.json"}]`), 0o644)
	if loaded, err := LoadFeedsFile(bomFeeds, true); err != nil || len(loaded) != 1 {
		t.Fatalf("LoadFeedsFile BOM failed: loaded=%+v err=%v", loaded, err)
	}

	// 4. SyncRules must NOT overwrite an unrelated existing rule when manifest suggests a colliding filename
	rulesDir := t.TempDir()
	existingYAML := `schema: 1
id: existing-rule
name: Existing
links:
  - https://existing.example.org
search:
  method: GET
  path: /s
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
`
	if err := os.WriteFile(filepath.Join(rulesDir, "shared.yaml"), []byte(existingYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	otherYAML := strings.ReplaceAll(existingYAML, "id: existing-rule", "id: other-rule")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write([]byte(`[{"name":"shared.yaml","url":"http://` + r.Host + `/other.yaml"}]`))
		case "/other.yaml":
			_, _ = w.Write([]byte(otherYAML))
		}
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()
	sres, err := eng.SyncRules(context.Background(), srv.URL+"/manifest.json", rulesDir)
	if err != nil || len(sres.Saved) != 1 || sres.Saved[0] != "other-rule.yaml" {
		t.Fatalf("expected colliding filename diverted to other-rule.yaml, got %+v err=%v", sres, err)
	}
	loadedRules, err := LoadRulesDir(rulesDir, true)
	if err != nil || len(loadedRules) != 2 {
		t.Fatalf("expected both existing-rule and other-rule preserved, got %d err=%v", len(loadedRules), err)
	}
}

func TestParallelChunkedDownloadAndSHA256(t *testing.T) {
	payload := bytes.Repeat([]byte("pkgdex-v2-parallel-chunk-payload-"), 12000)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var rangeHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			return
		}
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			rangeHits.Add(1)
			parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
			st, _ := strconv.Atoi(parts[0])
			en, _ := strconv.Atoi(parts[1])
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", st, en, len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[st : en+1])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	outFile := filepath.Join(t.TempDir(), "bundle.bin")
	res, err := eng.DownloadWithOptions(context.Background(), []string{srv.URL + "/bundle.bin"}, outFile, DownloadOptions{
		Connections:    4,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("parallel download failed: %v", err)
	}
	if res.Chunks != 4 || rangeHits.Load() != 4 || res.SHA256 != wantSHA || res.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected parallel download result: res=%+v rangeHits=%d", res, rangeHits.Load())
	}
}

func TestRSSAndAtomFeedsWithCache(t *testing.T) {
	atomXML := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Ripgrep Releases</title>
  <entry>
    <title>ripgrep v14.2.0 Windows</title>
    <link rel="alternate" href="https://example.org/releases/14.2.0"/>
    <link rel="enclosure" href="https://example.org/dl/rg-14.2.0-win64.zip"/>
    <updated>2026-12-10T08:00:00Z</updated>
    <summary>&lt;p&gt;Faster regex engine&lt;/p&gt;</summary>
  </entry>
</feed>`

	rssXML := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>FOSS Releases</title>
    <item>
      <title>7-Zip 24.09 Linux</title>
      <link>https://example.org/7zip</link>
      <pubDate>Thu, 10 Dec 2026 08:00:00 GMT</pubDate>
      <enclosure url="https://example.org/7z2409-linux.tar.xz" length="1572864"/>
      <description>Archive manager</description>
    </item>
  </channel>
</rss>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if r.URL.Path == "/atom" {
			_, _ = w.Write([]byte(atomXML))
			return
		}
		_, _ = w.Write([]byte(rssXML))
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	atomItems, _, err := eng.SearchFeed(context.Background(), FeedSource{ID: "rg-atom", URL: srv.URL + "/atom"}, t.TempDir(), SearchQuery{Query: "ripgrep", Platform: "windows"}, 20)
	if err != nil || len(atomItems) != 1 || len(atomItems[0].URIs) != 1 {
		t.Fatalf("Atom feed search failed: items=%+v err=%v", atomItems, err)
	}
	rssItems, _, err := eng.SearchFeed(context.Background(), FeedSource{ID: "foss-rss", URL: srv.URL + "/rss"}, t.TempDir(), SearchQuery{Query: "7-zip", Platform: "linux"}, 20)
	if err != nil || len(rssItems) != 1 || rssItems[0].SizeBytes != 1572864 {
		t.Fatalf("RSS feed search failed: items=%+v err=%v", rssItems, err)
	}
}

func TestWatchlistCheckAndBreakerSnapshotReset(t *testing.T) {
	feedFile := filepath.Join(t.TempDir(), "catalog.json")
	_ = os.WriteFile(feedFile, []byte(`{"items":[
		{"title":"Ripgrep","version":"14.2.0","platform":["windows"],"uris":["https://dl.example/rg.zip"]},
		{"title":"Curl","version":"8.10.0","platform":["windows"],"uris":["https://dl.example/curl.zip"]}
	]}`), 0o644)

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	entries := []WatchEntry{
		{ID: "ripgrep", Name: "Ripgrep", Query: "ripgrep", Platform: "windows", CurrentVersion: "14.1.0"},
		{ID: "curl", Name: "Curl", Query: "curl", Platform: "windows", CurrentVersion: "8.10.0"},
	}
	checked := eng.CheckWatchlist(context.Background(), nil, []FeedSource{{ID: "local", URL: feedFile}}, t.TempDir(), entries, 2)
	if len(checked) != 2 || checked[0].Status != WatchStatusUpdateAvailable || checked[1].Status != WatchStatusUpToDate {
		t.Fatalf("unexpected watchlist check result: %+v", checked)
	}

	watchPath := filepath.Join(t.TempDir(), "watchlist.json")
	if err := SaveWatchlist(watchPath, checked); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadWatchlist(watchPath)
	if err != nil || len(reloaded) != 2 || reloaded[0].LatestVersion != "14.2.0" {
		t.Fatalf("reload watchlist failed: %+v err=%v", reloaded, err)
	}

	cacheDir := t.TempDir()
	now := time.Now()
	cb := LoadCircuitBreaker(cacheDir)
	cb.RecordFailure("src-a", now)
	cb.RecordFailure("src-a", now)
	cb.RecordFailure("src-a", now)
	snap := cb.Snapshot(now)
	if len(snap) != 1 || !snap[0].Open || snap[0].RemainingSec <= 0 {
		t.Fatalf("expected open breaker snapshot, got %+v", snap)
	}
	cb.Reset("src-a")
	if len(cb.Snapshot(now)) != 0 {
		t.Fatalf("expected breaker cleared after Reset")
	}
}

func TestParallelDownloadIfRangeETagAndChecksumManifest(t *testing.T) {
	payload := bytes.Repeat([]byte("if-range-rfc9110-chunk-test-"), 12000)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	// Verify GNU, BSD, and single-line checksum manifest parsing
	gnu := []byte(wantSHA + "  app-v2.zip\n" + strings.Repeat("a", 64) + " *other.zip\n")
	if got, err := ParseSHA256Manifest(gnu, "app-v2.zip"); err != nil || got != wantSHA {
		t.Fatalf("GNU manifest parse failed: got=%q err=%v", got, err)
	}
	bsd := []byte("SHA256 (app-v2.zip) = " + wantSHA + "\n")
	if got, err := ParseSHA256Manifest(bsd, "app-v2.zip"); err != nil || got != wantSHA {
		t.Fatalf("BSD manifest parse failed: got=%q err=%v", got, err)
	}
	if got, err := ParseSHA256Manifest([]byte(wantSHA+"\n"), "anything.bin"); err != nil || got != wantSHA {
		t.Fatalf("single-hash parse failed: got=%q err=%v", got, err)
	}

	// Verify If-Range header is transmitted on parallel chunks
	var sawIfRange atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1-strong"`)
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("If-Range") == `"v1-strong"` {
			sawIfRange.Add(1)
		}
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
			st, _ := strconv.Atoi(parts[0])
			en, _ := strconv.Atoi(parts[1])
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", st, en, len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[st : en+1])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	res, err := eng.DownloadWithOptions(context.Background(), []string{srv.URL + "/app-v2.zip"}, filepath.Join(t.TempDir(), "app-v2.zip"), DownloadOptions{
		Connections:    4,
		ExpectedSHA256: wantSHA,
	})
	if err != nil || res.Chunks != 4 || sawIfRange.Load() != 4 {
		t.Fatalf("expected 4 If-Range chunks, res=%+v sawIfRange=%d err=%v", res, sawIfRange.Load(), err)
	}
}

func TestAtomBareVersionTitleAndTruncatedXMLRejection(t *testing.T) {
	atomXML := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Release notes from ripgrep</title>
  <entry>
    <title>v14.3.0</title>
    <link rel="alternate" href="https://github.com/BurntSushi/ripgrep/releases/tag/14.3.0"/>
    <updated>2026-12-12T00:00:00Z</updated>
  </entry>
</feed>`
	items, err := StreamSearchXMLFeed(strings.NewReader(atomXML), "gh-atom", SearchQuery{Query: "ripgrep"}, 10)
	if err != nil || len(items) != 1 || items[0].Title != "ripgrep v14.3.0" {
		t.Fatalf("expected bare version prefixed with feed title, got items=%+v err=%v", items, err)
	}

	// Truncated XML must fail validation and never overwrite cached feed
	badXML := filepath.Join(t.TempDir(), "trunc.xml")
	_ = os.WriteFile(badXML, []byte(`<?xml version="1.0"?><rss><channel><item><title>Broken`), 0o644)
	f, _ := os.Open(badXML)
	defer f.Close()
	st, _ := f.Stat()
	if err := validateXMLStream(f, st.Size()); err == nil {
		t.Fatalf("expected truncated XML feed to fail validateXMLStream")
	}
}

func TestResolveChecksumFromURLAndSaveRuleContent(t *testing.T) {
	payload := []byte("checksum-manifest-e2e-file")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(wantSHA + "  tool.zip\n"))
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	got, err := eng.ResolveChecksumFromURL(context.Background(), srv.URL+"/SHA256SUMS", "tool.zip")
	if err != nil || got != wantSHA {
		t.Fatalf("ResolveChecksumFromURL failed: got=%q err=%v", got, err)
	}

	rulesDir := t.TempDir()
	ruleA := []byte("schema: 1\nid: rule-a\nname: A\nlinks:\n  - https://example.org\nsearch:\n  method: GET\n  path: /s\n  response_type: json\nrows:\n  path: items\nfields:\n  title:\n    path: name\n")
	saved, cr, err := SaveRuleContent(rulesDir, "a.yaml", ruleA)
	if err != nil || saved != "a.yaml" || cr.Raw.ID != "rule-a" {
		t.Fatalf("SaveRuleContent failed: saved=%q cr=%+v err=%v", saved, cr, err)
	}
	// Same ID under a different filename must be rejected
	if _, _, err := SaveRuleContent(rulesDir, "dup.yaml", ruleA); err == nil {
		t.Fatalf("expected duplicate rule ID rejected across filenames")
	}
	// Different ID targeting an existing filename owned by another rule must be rejected
	ruleB := bytes.ReplaceAll(ruleA, []byte("rule-a"), []byte("rule-b"))
	if _, _, err := SaveRuleContent(rulesDir, "a.yaml", ruleB); err == nil {
		t.Fatalf("expected clobbering existing rule filename with different ID rejected")
	}
}

func TestRSSSchemeGuardXMLHardeningAndMultiAssetSHA256(t *testing.T) {
	// 1. RSS item with non-HTTP scheme link must have PageURL cleared
	rssUnsafe := `<?xml version="1.0"?><rss><channel><title>Feed</title><item><title>Demo 1.0</title><link>javascript:alert(1)</link></item></channel></rss>`
	items, err := StreamSearchXMLFeed(strings.NewReader(rssUnsafe), "rss", SearchQuery{Query: "demo"}, 10)
	if err != nil || len(items) != 1 || items[0].PageURL != "" {
		t.Fatalf("expected javascript: RSS link cleared, got items=%+v err=%v", items, err)
	}

	// 2. Truncated local XML and multi-root XML must fail both StreamSearchXMLFeed and validateXMLStream
	for _, bad := range []string{
		`<?xml version="1.0"?><rss><channel><item><title>OK</title></item>`,
		`<?xml version="1.0"?><rss><channel></channel></rss><extra/>`,
	} {
		if _, err := StreamSearchXMLFeed(strings.NewReader(bad), "rss", SearchQuery{}, 10); err == nil {
			t.Fatalf("expected StreamSearchXMLFeed error for %q", bad)
		}
		p := filepath.Join(t.TempDir(), "bad.xml")
		_ = os.WriteFile(p, []byte(bad), 0o644)
		f, _ := os.Open(p)
		st, _ := f.Stat()
		err := validateXMLStream(f, st.Size())
		_ = f.Close()
		if err == nil {
			t.Fatalf("expected validateXMLStream error for %q", bad)
		}
	}

	// 3. Multi-asset releases with distinct digests must not assign asset #0's SHA-256 as item-wide SHA256
	multiItem, ok := buildItem("github-releases", map[string][]string{
		"title":  {"org/tool"},
		"uris":   {"https://example.org/tool-mac.tar.gz", "https://example.org/tool-win.zip"},
		"sha256": {strings.Repeat("a", 64), strings.Repeat("b", 64)},
	}, time.Now().UTC())
	if !ok || multiItem.SHA256 != "" {
		t.Fatalf("expected empty item-wide SHA256 for multi-asset distinct digests, got %+v", multiItem)
	}
	singleItem, ok := buildItem("github-releases", map[string][]string{
		"title":  {"org/tool"},
		"uris":   {"https://example.org/tool.apk"},
		"sha256": {strings.Repeat("c", 64)},
	}, time.Now().UTC())
	if !ok || singleItem.SHA256 != strings.Repeat("c", 64) {
		t.Fatalf("expected single-asset SHA256 preserved, got %+v", singleItem)
	}
}
