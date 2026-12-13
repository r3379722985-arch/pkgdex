package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pkgdex/internal/engine"
)

func TestCLIVersionHelpValidateAndAllowEnvFormat(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), engine.Version) {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Top-level and subcommand -h must all exit 0
	for _, cmd := range [][]string{{"-h"}, {"ui", "-h"}, {"serve", "-h"}, {"search", "-h"}, {"watch", "-h"}, {"get", "-h"}, {"sync", "-h"}, {"mcp", "-h"}, {"debug", "-h"}, {"validate", "-h"}, {"doctor", "-h"}} {
		out.Reset()
		errBuf.Reset()
		if code := run(cmd, &out, &errBuf); code != 0 {
			t.Fatalf("expected %v exit 0, got %d (err=%q)", cmd, code, errBuf.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "-rules", filepath.Join(t.TempDir(), "missing")}, &out, &errBuf); code != 1 {
		t.Fatalf("expected validate missing dir exit 1, got %d", code)
	}

	badFeeds := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badFeeds, []byte(`[{"id":"x"}]`), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "-feeds", badFeeds}, &out, &errBuf); code != 1 {
		t.Fatalf("expected invalid feeds exit 1, got %d", code)
	}

	// Bare VAR without ruleID: prefix must be rejected (exit 2)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"search", "-allow-env", "GLOBAL_SECRET", "foo"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "ruleID:VAR") {
		t.Fatalf("expected bare -allow-env rejected with code 2, got code=%d err=%q", code, errBuf.String())
	}
}

func TestCLISearchLimitCheckFailOnEmptyAndEnvWarnings(t *testing.T) {
	var sawAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			sawAuth = r.Header.Get("X-Api-Key")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[
				{"title":"Tool F","ver":"6.0","dl":"http://` + r.Host + `/ok"},
				{"title":"Tool E","ver":"5.0","dl":"http://` + r.Host + `/ok"},
				{"title":"Tool D","ver":"4.0","dl":"http://` + r.Host + `/dead"},
				{"title":"Tool C","ver":"3.0","dl":"http://` + r.Host + `/ok"},
				{"title":"Tool B","ver":"2.0","dl":"http://` + r.Host + `/ok"},
				{"title":"Tool A","ver":"1.0","dl":"http://` + r.Host + `/ok"}
			]}`))
		case "/empty-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><table><tbody></tbody></table></body></html>`))
		case "/ok":
			w.WriteHeader(http.StatusOK)
		case "/dead":
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rulesDir := t.TempDir()
	ruleYAML := fmt.Sprintf(`schema: 1
id: demo
name: Demo
links:
  - %s
headers:
  X-Api-Key: "${CUSTOM_API_KEY}"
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
  download_url:
    path: dl
`, srv.URL)
	if err := os.WriteFile(filepath.Join(rulesDir, "demo.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. With env set: -limit 3 -check returns F, E, C, dropped_dead=1, and sends X-Api-Key
	t.Setenv("CUSTOM_API_KEY", "secret-123")
	var out, errBuf bytes.Buffer
	code := run([]string{
		"search", "tool", "-rules", rulesDir, "-allow-private",
		"-allow-env=demo:CUSTOM_API_KEY",
		"-limit", "3", "-check", "-json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("search failed: code=%d err=%q", code, errBuf.String())
	}
	if sawAuth != "secret-123" {
		t.Fatalf("expected scoped env header sent, got %q", sawAuth)
	}
	var rep engine.SearchReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode json output: %v (raw=%s)", err, out.String())
	}
	if len(rep.Items) != 3 || rep.DroppedDead != 1 || rep.Items[0].Title != "Tool F" || rep.Items[2].Title != "Tool C" {
		t.Fatalf("unexpected -limit/-check report: %+v", rep)
	}

	// 2. With allowed env unset: emits explicit warning instead of silent drop
	t.Setenv("CUSTOM_API_KEY", "")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"search", "-rules", rulesDir, "-allow-private",
		"-allow-env", "demo:CUSTOM_API_KEY", "-json", "tool",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	var missingRep engine.SearchReport
	if err := json.Unmarshal(out.Bytes(), &missingRep); err != nil {
		t.Fatal(err)
	}
	if len(missingRep.Warnings) == 0 || !strings.Contains(missingRep.Warnings[0].Err, "is not set") {
		t.Fatalf("expected missing env warning, got %+v", missingRep.Warnings)
	}

	// 3. Zero-row HTML rule with/without -fail-on-empty and dash-prefixed query via '--'
	emptyDir := t.TempDir()
	emptyYAML := fmt.Sprintf(`schema: 1
id: empty-html
name: Empty HTML
links:
  - %s
search:
  method: GET
  path: /empty-html
  response_type: html
rows:
  selector: "table tbody tr"
fields:
  title:
    selector: "td"
`, srv.URL)
	if err := os.WriteFile(filepath.Join(emptyDir, "empty.yaml"), []byte(emptyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"search", "-rules", emptyDir, "-allow-private", "--", "-dashquery"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected 0-row HTML without -fail-on-empty -> 0, got %d (err=%q)", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"search", "-rules", emptyDir, "-allow-private", "-fail-on-empty", "nothing"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected 0-row HTML with -fail-on-empty -> 1, got %d", code)
	}
}

func TestCLIWatchSubcommands(t *testing.T) {
	tmp := t.TempDir()
	watchFile := filepath.Join(tmp, "watchlist.json")
	feedData := filepath.Join(tmp, "feed.json")
	_ = os.WriteFile(feedData, []byte(`{"items":[{"title":"Via","version":"6.2.0","platform":["android"],"uris":["https://example.org/via.apk"]}]}`), 0o644)
	feedsFile := filepath.Join(tmp, "feeds.json")
	_ = os.WriteFile(feedsFile, []byte(`[{"id":"local","url":`+fmt.Sprintf("%q", feedData)+`}]`), 0o644)

	noRulesDir := filepath.Join(tmp, "norules")
	if err := os.MkdirAll(noRulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"watch", "add", "-watchlist", watchFile, "-version", "6.0.0", "-os", "android", "Via"}, &out, &errBuf); code != 0 {
		t.Fatalf("watch add failed: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	// Explicit nonexistent -rules directory must fail cleanly
	if code := run([]string{"watch", "check", "-watchlist", watchFile, "-rules", filepath.Join(tmp, "does-not-exist"), "-feeds", feedsFile}, &out, &errBuf); code != 1 {
		t.Fatalf("expected watch check with nonexistent explicit -rules to return 1, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"watch", "check", "-watchlist", watchFile, "-rules", noRulesDir, "-feeds", feedsFile, "-json"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "update_available") {
		t.Fatalf("watch check failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"watch", "mark", "-watchlist", watchFile, "via"}, &out, &errBuf); code != 0 {
		t.Fatalf("watch mark failed: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"watch", "rm", "-watchlist", watchFile, "via"}, &out, &errBuf); code != 0 {
		t.Fatalf("watch rm failed: code=%d err=%q", code, errBuf.String())
	}
}

func TestCLIDoctorCommand(t *testing.T) {
	tmp := t.TempDir()
	var out, errBuf bytes.Buffer
	code := run([]string{
		"doctor",
		"-rules", filepath.Join(tmp, "rules"),
		"-feeds", filepath.Join(tmp, "feeds.json"),
		"-watchlist", filepath.Join(tmp, "watchlist.json"),
		"-cache", filepath.Join(tmp, "cache"),
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "[OK]") {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIGetChecksumURLWithDirectoryAndQuery(t *testing.T) {
	payload := []byte("cli-get-checksum-dir-query-payload")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/app-v2.zip":
			_, _ = w.Write(payload)
		case "/releases/SHA256SUMS":
			_, _ = w.Write([]byte(wantSHA + "  app-v2.zip\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "downloads")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{
		"get", "-allow-private",
		"-o", outDir,
		"-checksum-url", srv.URL + "/releases/SHA256SUMS",
		srv.URL + "/releases/app-v2.zip?dl=1",
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), wantSHA) {
		t.Fatalf("pkgdex get with dir -o & query URL failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, "app-v2.zip")); err != nil {
		t.Fatalf("expected downloaded file in outDir: %v", err)
	}
}
