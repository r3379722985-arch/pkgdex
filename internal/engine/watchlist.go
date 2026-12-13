package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	WatchStatusUnchecked       = "unchecked"
	WatchStatusUpToDate        = "up_to_date"
	WatchStatusUpdateAvailable = "update_available"
	WatchStatusError           = "error"
)

// WatchEntry tracks a package/software across configured rules and feeds for version updates.
type WatchEntry struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Query          string     `json:"query"`
	Platform       string     `json:"platform,omitempty"`
	SourceID       string     `json:"source_id,omitempty"`
	CurrentVersion string     `json:"current_version,omitempty"`
	LatestVersion  string     `json:"latest_version,omitempty"`
	LatestTitle    string     `json:"latest_title,omitempty"`
	LatestURL      string     `json:"latest_url,omitempty"`
	LatestURIs     []string   `json:"latest_uris,omitempty"`
	LatestSHA256   string     `json:"latest_sha256,omitempty"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
	Status         string     `json:"status,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
}

func NormalizeWatchID(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' || r == '.' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "app"
	}
	return out
}

func LoadWatchlist(path string) ([]WatchEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	if len(b) == 0 {
		return nil, nil
	}
	var list []WatchEntry
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("decode watchlist %s: %w", path, err)
	}
	for i := range list {
		list[i].ID = strings.TrimSpace(list[i].ID)
		list[i].Name = strings.TrimSpace(list[i].Name)
		list[i].Query = strings.TrimSpace(list[i].Query)
		if list[i].Query == "" {
			list[i].Query = list[i].Name
		}
		if list[i].Name == "" {
			list[i].Name = list[i].Query
		}
		if list[i].ID == "" {
			list[i].ID = NormalizeWatchID(list[i].Name)
		}
		if list[i].Status == "" {
			list[i].Status = WatchStatusUnchecked
		}
	}
	return list, nil
}

func SaveWatchlist(path string, list []WatchEntry) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if list == nil {
		list = []WatchEntry{}
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}

// CheckWatchlist concurrently checks all tracked entries against rules & feeds and compares versions.
func (e *Engine) CheckWatchlist(
	ctx context.Context,
	rules []*CompiledRule,
	feeds []FeedSource,
	cacheDir string,
	entries []WatchEntry,
	concurrency int,
) []WatchEntry {
	if len(entries) == 0 {
		return []WatchEntry{}
	}
	if concurrency <= 0 {
		concurrency = 4
	}

	out := make([]WatchEntry, len(entries))
	copy(out, entries)

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range out {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				out[idx].Status = WatchStatusError
				out[idx].LastError = ctx.Err().Error()
				return
			}
			out[idx] = e.checkSingleWatchEntry(ctx, rules, feeds, cacheDir, out[idx])
		}()
	}
	wg.Wait()
	return out
}

func (e *Engine) checkSingleWatchEntry(
	ctx context.Context,
	rules []*CompiledRule,
	feeds []FeedSource,
	cacheDir string,
	entry WatchEntry,
) WatchEntry {
	now := time.Now().UTC()
	entry.CheckedAt = &now
	entry.LastError = ""

	filteredRules := rules
	filteredFeeds := feeds
	if sid := strings.TrimSpace(entry.SourceID); sid != "" {
		filteredRules = nil
		for _, r := range rules {
			if strings.EqualFold(r.Raw.ID, sid) {
				filteredRules = append(filteredRules, r)
			}
		}
		filteredFeeds = nil
		for _, f := range feeds {
			if strings.EqualFold(firstNonEmpty(f.ID, f.Name), sid) {
				filteredFeeds = append(filteredFeeds, f)
			}
		}
	}
	if len(filteredRules) == 0 && len(filteredFeeds) == 0 {
		entry.Status = WatchStatusError
		entry.LastError = fmt.Sprintf("no matching source configured (source_id=%q)", entry.SourceID)
		return entry
	}

	rep := e.SearchAll(ctx, filteredRules, filteredFeeds, cacheDir, SearchQuery{
		Query:    entry.Query,
		Platform: entry.Platform,
	}, 4, 0)

	if len(rep.Items) == 0 {
		entry.Status = WatchStatusError
		if len(rep.Errors) > 0 {
			entry.LastError = rep.Errors[0].SourceID + ": " + rep.Errors[0].Err
		} else {
			entry.LastError = "no matching releases found"
		}
		return entry
	}

	best := rep.Items[0]
	for _, it := range rep.Items {
		if it.Version != "" {
			best = it
			break
		}
	}

	entry.LatestTitle = best.Title
	entry.LatestVersion = best.Version
	entry.LatestURL = best.PageURL
	if entry.LatestURL == "" && len(best.URIs) > 0 {
		entry.LatestURL = best.URIs[0]
	}
	entry.LatestURIs = append([]string(nil), best.URIs...)
	entry.LatestSHA256 = best.SHA256

	if best.Version == "" {
		entry.Status = WatchStatusUpToDate
		return entry
	}
	if entry.CurrentVersion == "" || CompareVersion(best.Version, entry.CurrentVersion) > 0 {
		entry.Status = WatchStatusUpdateAvailable
	} else {
		entry.Status = WatchStatusUpToDate
	}
	return entry
}
