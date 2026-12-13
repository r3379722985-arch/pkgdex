package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pkgdex/internal/engine"
)

func TestVersionValidateAndLocalFeedSearch(t *testing.T) {
	if Version() != engine.Version {
		t.Fatalf("version mismatch: %q vs %q", Version(), engine.Version)
	}

	rulesDir := t.TempDir()
	sampleRule := `schema: 1
id: sample-rule
name: Sample Rule
links:
  - https://example.org
search:
  method: GET
  path: /search
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
`
	if err := os.WriteFile(filepath.Join(rulesDir, "sample.yaml"), []byte(sampleRule), 0o644); err != nil {
		t.Fatal(err)
	}

	valJSON, err := ValidateRules(rulesDir)
	if err != nil {
		t.Fatalf("ValidateRules failed: %v", err)
	}
	var vr validateResult
	if err := json.Unmarshal([]byte(valJSON), &vr); err != nil || vr.Count != 1 || vr.Rules[0].ID != "sample-rule" {
		t.Fatalf("unexpected validate result: %s err=%v", valJSON, err)
	}

	// Search via local static JSON feed (no network required)
	feedData := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(feedData, []byte(`{"schema":1,"name":"Local","items":[{"title":"Via Browser","version":"6.1.0","platform":["android"],"size":"1.8 MB","uris":["https://example.org/via.apk"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	feedsFile := filepath.Join(t.TempDir(), "feeds.json")
	feedsList, _ := json.Marshal([]engine.FeedSource{{ID: "local", Name: "Local", URL: feedData}})
	if err := os.WriteFile(feedsFile, feedsList, 0o644); err != nil {
		t.Fatal(err)
	}
	if cnt, err := ValidateFeeds(feedsFile); err != nil || cnt != 1 {
		t.Fatalf("ValidateFeeds failed: cnt=%d err=%v", cnt, err)
	}

	emptyRules := t.TempDir()
	outJSON, err := Search(emptyRules, feedsFile, t.TempDir(), "via", "android", 10, 10, false)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	var rep engine.SearchReport
	if err := json.Unmarshal([]byte(outJSON), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || !strings.Contains(rep.Items[0].Title, "Via") {
		t.Fatalf("unexpected search report: %+v", rep)
	}
}

func TestValidateCatalogAndCancelSearch(t *testing.T) {
	goodHydra := filepath.Join(t.TempDir(), "hydra.json")
	_ = os.WriteFile(goodHydra, []byte(`{"name":"HydraFeed","downloads":[{"title":"App","uris":["https://dl/1"]}]}`), 0o644)
	name, err := ValidateCatalog(goodHydra)
	if err != nil || name != "HydraFeed" {
		t.Fatalf("expected HydraFeed catalog valid, name=%q err=%v", name, err)
	}

	badObj := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badObj, []byte(`{"hello":"world"}`), 0o644)
	if _, err := ValidateCatalog(badObj); err == nil {
		t.Fatalf("expected non-catalog JSON object rejected")
	}

	CancelSearch() // no-op when idle must not panic
}

func TestResetBreakerNoError(t *testing.T) {
	if err := ResetBreaker(t.TempDir(), ""); err != nil {
		t.Fatalf("ResetBreaker failed: %v", err)
	}
}
