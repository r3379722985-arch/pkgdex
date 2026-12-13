package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return string(b)
}

func TestUIServerSecurityRuleEditorWatchlistBackupAndDownloads(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	_ = os.MkdirAll(rulesDir, 0o755)
	feedsPath := filepath.Join(tmp, "feeds.json")
	watchPath := filepath.Join(tmp, "watchlist.json")
	cacheDir := filepath.Join(tmp, "cache")
	dlDir := filepath.Join(tmp, "downloads")

	payload := []byte("hello-pkgdex-ui-download")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog.json":
			_, _ = w.Write([]byte(`{"items":[{"title":"DemoApp","version":"2.1.0","platform":["windows"],"uris":["http://` + r.Host + `/demo.bin"]}]}`))
		case "/demo.bin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/SHA256SUMS":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(wantSHA + "  same.bin\n"))
		}
	}))
	defer up.Close()

	_ = os.WriteFile(feedsPath, []byte(`[{"id":"mock","name":"Mock","url":"`+up.URL+`/catalog.json"}]`), 0o644)

	srv, err := NewServer(Config{
		RulesDir:       rulesDir,
		FeedsPath:      feedsPath,
		WatchlistPath:  watchPath,
		CacheDir:       cacheDir,
		DownloadDir:    dlDir,
		AllowPrivateIP: true,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	doReq := func(method, target, body string, withToken bool) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, target, r)
		if withToken {
			req.Header.Set("X-Pkgdex-Token", srv.Token())
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET / injects token and sets CSP
	rec := doReq(http.MethodGet, "/", "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), srv.Token()) || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("expected index.html with token & CSP, status=%d", rec.Code)
	}

	// 2. Both GET and POST /api/* MUST require X-Pkgdex-Token header (403 without token or via query param on non-SSE routes)
	for _, check := range [][2]string{
		{http.MethodGet, "/api/info"},
		{http.MethodGet, "/api/info?token=" + srv.Token()},
		{http.MethodGet, "/api/sources"},
		{http.MethodPost, "/api/search"},
		{http.MethodPost, "/api/search?token=" + srv.Token()},
		{http.MethodGet, "/api/events"},
	} {
		if r := doReq(check[0], check[1], `{"query":"demo"}`, false); r.Code != http.StatusForbidden {
			t.Fatalf("expected 403 without header token for %s %s, got %d", check[0], check[1], r.Code)
		}
	}
	// SSE /api/events accepts ?token= query auth and streams initial snapshot cleanly
	sseCtx, sseCancel := context.WithCancel(context.Background())
	sseCancel()
	sseReq := httptest.NewRequest(http.MethodGet, "/api/events?token="+srv.Token(), nil).WithContext(sseCtx)
	sseRec := httptest.NewRecorder()
	srv.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || !strings.Contains(sseRec.Body.String(), "downloads_snapshot") {
		t.Fatalf("expected 200 SSE snapshot with ?token=, got %d %s", sseRec.Code, sseRec.Body.String())
	}

	// 3. Search with token returns DemoApp (even if an unrelated broken YAML rule exists on disk)
	brokenRulePath := filepath.Join(rulesDir, "broken.yaml")
	_ = os.WriteFile(brokenRulePath, []byte("schema: 99\n"), 0o644)
	if r := doReq(http.MethodPost, "/api/search", `{"query":"demo"}`, true); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "DemoApp") || !strings.Contains(r.Body.String(), "broken.yaml") {
		t.Fatalf("search with broken rule failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodDelete, "/api/rules/content?file=broken.yaml", "", true); r.Code != http.StatusOK {
		t.Fatalf("delete broken rule failed: %d %s", r.Code, r.Body.String())
	}

	// 4. Live Rule Editor: reject invalid YAML, accept valid YAML, read back, block traversal
	if r := doReq(http.MethodPut, "/api/rules/content", mustJSON(t, map[string]string{
		"file":    "bad.yaml",
		"content": "schema: 99\n",
	}), true); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid rule YAML, got %d", r.Code)
	}
	validYAML := "schema: 1\nid: live-rule\nname: Live\nlinks:\n  - https://example.org\nsearch:\n  method: GET\n  path: /s\n  response_type: json\nrows:\n  path: items\nfields:\n  title:\n    path: name\n"
	if r := doReq(http.MethodPut, "/api/rules/content", mustJSON(t, map[string]string{
		"file":    "live.yaml",
		"content": validYAML,
	}), true); r.Code != http.StatusOK {
		t.Fatalf("save valid rule failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/api/rules/content?file=live.yaml", "", true); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "live-rule") {
		t.Fatalf("read saved rule failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/api/rules/content?file=../feeds.json", "", true); r.Code != http.StatusBadRequest {
		t.Fatalf("expected traversal blocked in /api/rules/content, got %d", r.Code)
	}

	// 4b. Feed mutations and backup restore must reject local filesystem URLs
	if r := doReq(http.MethodPost, "/api/sources/feed", `{"name":"local","url":"/etc/passwd"}`, true); r.Code != http.StatusBadRequest {
		t.Fatalf("expected local feed path rejected on /api/sources/feed, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/backup", `{"feeds":[{"id":"local","url":"/etc/passwd"}],"watchlist":[]}`, true); r.Code != http.StatusBadRequest {
		t.Fatalf("expected local feed path rejected on /api/backup, got %d", r.Code)
	}

	// 5. Watchlist + Backup export/restore
	if r := doReq(http.MethodPost, "/api/watchlist", `{"name":"DemoApp","query":"demo","current_version":"1.0.0"}`, true); r.Code != http.StatusOK {
		t.Fatalf("watchlist add failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/watchlist/check", `{}`, true); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "update_available") {
		t.Fatalf("watchlist check failed: %d %s", r.Code, r.Body.String())
	}
	bakRec := doReq(http.MethodGet, "/api/backup", "", true)
	if bakRec.Code != http.StatusOK || !strings.Contains(bakRec.Body.String(), "DemoApp") {
		t.Fatalf("backup export failed: %d %s", bakRec.Code, bakRec.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/backup", bakRec.Body.String(), true); r.Code != http.StatusOK {
		t.Fatalf("backup restore failed: %d %s", r.Code, r.Body.String())
	}

	// 6. Concurrent downloads with identical filename get distinct output paths and both verify checksum_url
	dlBody1 := mustJSON(t, map[string]any{
		"title":        "D1",
		"url":          up.URL + "/demo.bin",
		"filename":     "same.bin",
		"checksum_url": up.URL + "/SHA256SUMS",
	})
	dlBody2 := mustJSON(t, map[string]any{
		"title":        "D2",
		"url":          up.URL + "/demo.bin",
		"filename":     "same.bin",
		"checksum_url": up.URL + "/SHA256SUMS",
	})
	r1 := doReq(http.MethodPost, "/api/downloads", dlBody1, true)
	r2 := doReq(http.MethodPost, "/api/downloads", dlBody2, true)
	if r1.Code != http.StatusAccepted || r2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for both downloads, got %d & %d", r1.Code, r2.Code)
	}
	var t1, t2 DownloadTask
	_ = json.Unmarshal(r1.Body.Bytes(), &t1)
	_ = json.Unmarshal(r2.Body.Bytes(), &t2)
	if t1.OutputPath == t2.OutputPath {
		t.Fatalf("concurrent same-filename downloads collided on path %q", t1.OutputPath)
	}

	deadline := time.Now().Add(5 * time.Second)
	completed := 0
	verified := 0
	for time.Now().Before(deadline) {
		rec = doReq(http.MethodGet, "/api/downloads", "", true)
		var resp struct {
			Tasks []DownloadTask `json:"tasks"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		completed = 0
		verified = 0
		for _, tk := range resp.Tasks {
			if tk.Status == "completed" {
				completed++
				if tk.Verified {
					verified++
				}
			}
		}
		if completed == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if completed != 2 || verified != 2 {
		t.Fatalf("expected 2 completed+verified downloads, got completed=%d verified=%d", completed, verified)
	}
}
