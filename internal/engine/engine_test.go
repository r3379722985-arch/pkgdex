package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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

	// Cross-host redirect and HTTPS->HTTP downgrade must strip env-expanded sensitive headers
	baseCtx := context.WithValue(context.Background(), sensitiveHeadersCtxKey{}, []string{"Authorization", "X-Key"})
	origHTTPS, _ := http.NewRequestWithContext(baseCtx, http.MethodGet, "https://api.example.org/search", nil)

	crossHostReq, _ := http.NewRequestWithContext(baseCtx, http.MethodGet, "https://cdn.other.org/search", nil)
	crossHostReq.Header.Set("Authorization", "Bearer tok-a")
	crossHostReq.Header.Set("X-Key", "shared")
	crossHostReq.Header.Set("Accept", "application/json")
	if err := eng.Client.CheckRedirect(crossHostReq, []*http.Request{origHTTPS}); err != nil {
		t.Fatalf("cross-host redirect unexpected err: %v", err)
	}
	if crossHostReq.Header.Get("Authorization") != "" || crossHostReq.Header.Get("X-Key") != "" {
		t.Fatalf("expected sensitive headers stripped on cross-host redirect, got %+v", crossHostReq.Header)
	}
	if crossHostReq.Header.Get("Accept") != "application/json" {
		t.Fatalf("expected non-sensitive header preserved, got %q", crossHostReq.Header.Get("Accept"))
	}

	downgradeReq, _ := http.NewRequestWithContext(baseCtx, http.MethodGet, "http://api.example.org/search", nil)
	downgradeReq.Header.Set("Authorization", "Bearer tok-a")
	if err := eng.Client.CheckRedirect(downgradeReq, []*http.Request{origHTTPS}); err != nil {
		t.Fatalf("downgrade redirect unexpected err: %v", err)
	}
	if downgradeReq.Header.Get("Authorization") != "" {
		t.Fatalf("expected sensitive header stripped on HTTPS->HTTP downgrade")
	}

	sameOriginReq, _ := http.NewRequestWithContext(baseCtx, http.MethodGet, "https://api.example.org:443/v2/search", nil)
	sameOriginReq.Header.Set("Authorization", "Bearer tok-a")
	if err := eng.Client.CheckRedirect(sameOriginReq, []*http.Request{origHTTPS}); err != nil {
		t.Fatalf("same-origin redirect unexpected err: %v", err)
	}
	if sameOriginReq.Header.Get("Authorization") != "Bearer tok-a" {
		t.Fatalf("expected sensitive header preserved on same-host equivalent-port HTTPS redirect")
	}

	crossPortReq, _ := http.NewRequestWithContext(baseCtx, http.MethodGet, "https://api.example.org:9443/search", nil)
	crossPortReq.Header.Set("Authorization", "Bearer tok-a")
	if err := eng.Client.CheckRedirect(crossPortReq, []*http.Request{origHTTPS}); err != nil {
		t.Fatalf("cross-port redirect unexpected err: %v", err)
	}
	if crossPortReq.Header.Get("Authorization") != "" {
		t.Fatalf("expected sensitive header stripped on cross-port redirect")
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

func TestStreamAndRemoteFeedUTF8BOM(t *testing.T) {
	bom := "\xEF\xBB\xBF"

	// Direct StreamSearchFeed with BOM + array root
	arrPayload := bom + `[{"title":"Gamma v1.2","version":"1.2","uris":["https://dl.example/gamma.zip"]}]`
	items, warns, err := StreamSearchFeedWithWarnings(strings.NewReader(arrPayload), "bom-arr", SearchQuery{Query: "gamma"}, 10)
	if err != nil || len(warns) != 0 || len(items) != 1 || items[0].Title != "Gamma v1.2" {
		t.Fatalf("BOM array feed failed: items=%+v warns=%v err=%v", items, warns, err)
	}

	// Direct StreamSearchFeed with BOM + object root
	objPayload := bom + `{"schema":1,"name":"BOMFeed","items":[{"title":"Delta","version":"2.0"}]}`
	items, warns, err = StreamSearchFeedWithWarnings(strings.NewReader(objPayload), "", SearchQuery{Query: "delta"}, 10)
	if err != nil || len(warns) != 0 || len(items) != 1 || items[0].SourceID != "BOMFeed" {
		t.Fatalf("BOM object feed failed: items=%+v warns=%v err=%v", items, warns, err)
	}

	// Remote HTTP feed sync + validateJSONStream + cache read with BOM + array root
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(arrPayload))
	}))
	defer srv.Close()

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()
	got, warn, err := eng.SearchFeed(context.Background(), FeedSource{ID: "bom-remote", URL: srv.URL, CacheTTL: "0s"}, t.TempDir(), SearchQuery{Query: "gamma"}, 10)
	if err != nil || warn != "" || len(got) != 1 || got[0].Title != "Gamma v1.2" {
		t.Fatalf("remote BOM feed failed: items=%+v warn=%q err=%v", got, warn, err)
	}

	// UTF-8 BOM in feeds.json and live JSON API response
	feedsPath := filepath.Join(t.TempDir(), "feeds.json")
	if err := os.WriteFile(feedsPath, []byte(bom+`[{"id":"bom-cfg","url":"https://example.org/feed.json"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	feeds, err := LoadFeedsFile(feedsPath, true)
	if err != nil || len(feeds) != 1 || feeds[0].ID != "bom-cfg" {
		t.Fatalf("LoadFeedsFile with BOM failed: feeds=%+v err=%v", feeds, err)
	}

	bomRule, err := CompileRule(Rule{
		Schema: 1,
		ID:     "bom-json",
		Links:  []string{"https://api.example.org"},
		Search: SearchSpec{Method: "GET", Path: "/q", ResponseType: "json"},
		Rows:   RowSpec{Path: "items"},
		Fields: map[string]FieldSpec{"title": {Path: "name"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse("https://api.example.org/q")
	bomItems, err := ParseResponse(strings.NewReader(bom+`{"items":[{"name":"BOMItem"}]}`), base, bomRule)
	if err != nil || len(bomItems) != 1 || bomItems[0].Title != "BOMItem" {
		t.Fatalf("ParseResponse with UTF-8 BOM failed: items=%+v err=%v", bomItems, err)
	}

	// Truncated or concatenated local JSON feeds must be rejected by StreamSearchFeedWithWarnings
	for _, bad := range []string{
		`[{"title":"Alpha"}`,
		`{"items":[{"title":"Alpha"}]`,
		`{"items":[{"title":"Alpha"}`,
		`[{"title":"Alpha"}][{"title":"Beta"}]`,
		`{"items":[{"title":"Alpha"}]}{"extra":1}`,
	} {
		if _, _, err := StreamSearchFeedWithWarnings(strings.NewReader(bad), "local", SearchQuery{Query: "alpha"}, 10); err == nil {
			t.Fatalf("expected truncated/concatenated feed rejected: %s", bad)
		}
	}
}

func TestNestedJSONFieldWarningsInFeedAndRules(t *testing.T) {
	// 1. Feed flexString/flexStrings nested object & nested array values emit warnings instead of silent drop
	feedJSON := `{"schema":1,"items":[
		{"title":{"en":"Nested Title"},"version":"1.0"},
		{"title":"Good Tool","version":{"major":2},"uris":["https://dl.example/ok",{"url":"https://dl.example/nested"}],"tags":{"primary":"cli"}}
	]}`
	items, warns, err := StreamSearchFeedWithWarnings(strings.NewReader(feedJSON), "nested-feed", SearchQuery{Query: "good"}, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 1 || items[0].Title != "Good Tool" || len(items[0].URIs) != 1 || items[0].URIs[0] != "https://dl.example/ok" {
		t.Fatalf("unexpected items: %+v", items)
	}
	joined := strings.Join(warns, "\n")
	for _, field := range []string{`"tags"`, `"title"`, `"uris"`, `"version"`} {
		if !strings.Contains(joined, field) {
			t.Fatalf("expected warning mentioning %s, got warns=%v", field, warns)
		}
	}

	// 2. Live JSON rule ParseResponseWithWarnings and ExecuteDebug emit warnings when field path hits a nested object
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"title":{"en":"Wrapped"},"ver":"1.0"},{"title":"Valid","ver":{"raw":"2.0"}}]}`))
	}))
	defer srv.Close()

	ruleYAML := `
schema: 1
id: nested-json
name: Nested JSON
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
    path: title
  version:
    path: ver
    optional: true
`
	cr, err := LoadRule(strings.NewReader(ruleYAML))
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngineWithOptions(Options{AllowPrivateIP: true})
	defer eng.Close()

	rep := eng.SearchAll(context.Background(), []*CompiledRule{cr}, nil, t.TempDir(), SearchQuery{Query: "q"}, 2, 10)
	if len(rep.Errors) != 0 || len(rep.Items) != 1 || rep.Items[0].Title != "Valid" {
		t.Fatalf("unexpected SearchAll report: %+v", rep)
	}
	if len(rep.Warnings) != 2 {
		t.Fatalf("expected 2 nested-object warnings (title & version), got %+v", rep.Warnings)
	}

	dbg, err := eng.ExecuteDebug(context.Background(), cr, SearchQuery{Query: "q"}, 5)
	if err != nil {
		t.Fatalf("ExecuteDebug failed: %v", err)
	}
	dbgWarns := strings.Join(dbg.Warnings, "\n")
	if !strings.Contains(dbgWarns, `"title"`) || !strings.Contains(dbgWarns, `"version"`) {
		t.Fatalf("expected ExecuteDebug warnings for nested objects, got %v", dbg.Warnings)
	}
}
