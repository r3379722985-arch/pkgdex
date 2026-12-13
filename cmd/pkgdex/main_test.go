package main

import (
	"bytes"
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
	for _, cmd := range [][]string{{"-h"}, {"search", "-h"}, {"get", "-h"}, {"sync", "-h"}, {"mcp", "-h"}, {"debug", "-h"}, {"validate", "-h"}} {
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
