package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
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
	for _, cmd := range [][]string{{"-h"}, {"search", "-h"}, {"debug", "-h"}, {"validate", "-h"}} {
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

func TestParseFlexibleFlagsEdgeCases(t *testing.T) {
	newFS := func() (*flag.FlagSet, *int, *bool, *string) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		lim := fs.Int("limit", 10, "")
		asJSON := fs.Bool("json", false, "")
		rules := fs.String("rules", "./rules", "")
		return fs, lim, asJSON, rules
	}

	// Mixed positional + flags + '--' terminator + standalone '-'
	fs, lim, asJSON, rules := newFS()
	pos, setFlags, err := parseFlexibleFlags(fs, []string{"hello", "-limit", "5", "-", "-json=true", "--rules=./r", "--", "-limit", "99"})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if *lim != 5 || !*asJSON || *rules != "./r" || !setFlags["rules"] || !setFlags["limit"] {
		t.Fatalf("unexpected parsed flags: lim=%d json=%v rules=%q set=%v", *lim, *asJSON, *rules, setFlags)
	}
	if got := strings.Join(pos, "|"); got != "hello|-|-limit|99" {
		t.Fatalf("unexpected positional args: %q", got)
	}

	// Bool flag does not swallow following positional argument
	fs, _, asJSON, _ = newFS()
	pos, _, err = parseFlexibleFlags(fs, []string{"-json", "true"})
	if err != nil || !*asJSON || len(pos) != 1 || pos[0] != "true" {
		t.Fatalf("bool flag should not consume positional arg: json=%v pos=%v err=%v", *asJSON, pos, err)
	}

	// Missing value for non-bool flag errors cleanly
	fs, _, _, _ = newFS()
	if _, _, err := parseFlexibleFlags(fs, []string{"query", "-limit"}); err == nil {
		t.Fatalf("expected error for missing -limit value")
	}

	// Help flag after positional arg returns flag.ErrHelp
	fs, _, _, _ = newFS()
	if _, _, err := parseFlexibleFlags(fs, []string{"query", "-h"}); err != flag.ErrHelp {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
}

func TestCLIDebugPrintsNestedObjectWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"title":{"en":"Nested"}}]}`))
	}))
	defer srv.Close()

	rulePath := filepath.Join(t.TempDir(), "nested.yaml")
	ruleYAML := fmt.Sprintf(`schema: 1
id: nested
name: Nested
links:
  - %s
search:
  method: GET
  path: /search
  response_type: json
rows:
  path: items
fields:
  title:
    path: title
`, srv.URL)
	if err := os.WriteFile(rulePath, []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"debug", "-rule", rulePath, "-allow-private", "q"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("debug failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `Warning: field "title" ignored nested object/array value`) {
		t.Fatalf("expected nested object warning on stderr, got %q", errBuf.String())
	}

	// Local JSON feed with BOM + nested flexString field also surfaces warnings in CLI search -json
	tmpDir := t.TempDir()
	feedDataPath := filepath.Join(tmpDir, "catalog.json")
	if err := os.WriteFile(feedDataPath, []byte("\xEF\xBB\xBF"+`[{"title":"Alpha","version":{"major":1}},{"title":{"en":"Skipped"}}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	feedsCfg, err := json.Marshal([]engine.FeedSource{{ID: "local-cat", URL: feedDataPath}})
	if err != nil {
		t.Fatal(err)
	}
	feedsPath := filepath.Join(tmpDir, "feeds.json")
	if err := os.WriteFile(feedsPath, feedsCfg, 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"search", "-rules", filepath.Join(tmpDir, "empty-rules"), "-feeds", feedsPath, "-json", "alpha"}, &out, &errBuf)
	if code != 1 {
		// -rules was explicitly passed and does not exist -> load rules failed (exit 1)
		t.Fatalf("expected explicit missing -rules to exit 1, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if err := os.MkdirAll(filepath.Join(tmpDir, "empty-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	code = run([]string{"search", "-rules", filepath.Join(tmpDir, "empty-rules"), "-feeds", feedsPath, "-json", "alpha"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("search local feed failed: code=%d err=%q", code, errBuf.String())
	}
	var rep engine.SearchReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode json report: %v", err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Title != "Alpha" || len(rep.Warnings) != 2 {
		t.Fatalf("unexpected local feed report: %+v", rep)
	}
}
