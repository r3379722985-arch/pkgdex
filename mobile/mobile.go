package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"pkgdex/internal/engine"
)

var (
	activeMu     sync.Mutex
	activeSeq    uint64
	activeCancel context.CancelFunc
)

type ruleSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ResponseType string `json:"response_type"`
	Method       string `json:"method"`
	Mirrors      int    `json:"mirrors"`
}

type validateResult struct {
	Count int           `json:"count"`
	Rules []ruleSummary `json:"rules"`
}

// Version returns the embedded pkgdex core version.
func Version() string {
	return engine.Version
}

// CancelSearch cancels any in-flight Search call immediately.
func CancelSearch() {
	activeMu.Lock()
	cancel := activeCancel
	activeCancel = nil
	activeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func setActiveCancel(cancel context.CancelFunc) uint64 {
	activeMu.Lock()
	activeSeq++
	seq := activeSeq
	prev := activeCancel
	activeCancel = cancel
	activeMu.Unlock()
	if prev != nil {
		prev()
	}
	return seq
}

func clearActiveCancel(seq uint64) {
	activeMu.Lock()
	if activeSeq == seq {
		activeCancel = nil
	}
	activeMu.Unlock()
}

// ValidateRules validates all YAML rules inside rulesDir and returns a JSON summary.
func ValidateRules(rulesDir string) (string, error) {
	rules, err := engine.LoadRulesDir(rulesDir, true)
	if err != nil {
		return "", err
	}
	res := validateResult{
		Count: len(rules),
		Rules: make([]ruleSummary, 0, len(rules)),
	}
	for _, r := range rules {
		res.Rules = append(res.Rules, ruleSummary{
			ID:           r.Raw.ID,
			Name:         r.Raw.Name,
			ResponseType: r.Raw.Search.ResponseType,
			Method:       r.Method,
			Mirrors:      len(r.Raw.Links),
		})
	}
	b, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ValidateFeeds validates a feeds.json subscription list and returns the number of feeds.
func ValidateFeeds(feedsPath string) (int32, error) {
	feeds, err := engine.LoadFeedsFile(feedsPath, true)
	if err != nil {
		return 0, err
	}
	return int32(len(feeds)), nil
}

// ValidateCatalog performs an O(1)-memory streaming check for a standalone static catalog JSON/JSON.GZ.
func ValidateCatalog(catalogPath string) (string, error) {
	return engine.ValidateCatalog(catalogPath)
}

// Search executes a multi-source search across YAML rules and JSON feeds, returning SearchReport JSON.
func Search(rulesDir, feedsPath, cacheDir, query, platform string, limit, timeoutSec int32, checkLinks bool) (string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return "", fmt.Errorf("search query is required")
	}

	rules, err := engine.LoadRulesDir(rulesDir, false)
	if err != nil {
		return "", fmt.Errorf("load rules: %w", err)
	}
	var feeds []engine.FeedSource
	if strings.TrimSpace(feedsPath) != "" {
		feeds, err = engine.LoadFeedsFile(feedsPath, false)
		if err != nil {
			return "", fmt.Errorf("load feeds: %w", err)
		}
	}
	if len(rules) == 0 && len(feeds) == 0 {
		return "", fmt.Errorf("no rules or feeds loaded")
	}

	if timeoutSec <= 0 {
		timeoutSec = 25
	}
	opCtx, opCancel := context.WithCancel(context.Background())
	seq := setActiveCancel(opCancel)
	defer func() {
		opCancel()
		clearActiveCancel(seq)
	}()

	eng := engine.NewEngine()
	defer eng.Close()

	report := eng.RunSearch(opCtx, engine.SearchRequest{
		Rules:         rules,
		Feeds:         feeds,
		CacheDir:      cacheDir,
		Query:         engine.SearchQuery{Query: query, Platform: strings.TrimSpace(platform)},
		Limit:         int(limit),
		CheckLinks:    checkLinks,
		SearchTimeout: time.Duration(timeoutSec) * time.Second,
	})
	if opCtx.Err() != nil {
		return "", opCtx.Err()
	}

	b, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DebugRule traces extraction and filters for a single YAML rule and returns DebugReport JSON.
func DebugRule(rulePath, query, platform string, maxRows, timeoutSec int32) (string, error) {
	query = strings.TrimSpace(query)
	if rulePath == "" || query == "" {
		return "", fmt.Errorf("rule path and query are required")
	}
	rule, err := engine.LoadRuleFile(rulePath)
	if err != nil {
		return "", err
	}
	if timeoutSec <= 0 {
		timeoutSec = 20
	}
	if maxRows <= 0 {
		maxRows = 3
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	eng := engine.NewEngine()
	defer eng.Close()

	rep, err := eng.ExecuteDebug(ctx, rule, engine.SearchQuery{
		Query:    query,
		Platform: strings.TrimSpace(platform),
	}, int(maxRows))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SyncRules downloads and validates a YAML rule or JSON rule manifest into rulesDir, returning JSON summary.
func SyncRules(sourceURL, rulesDir string, timeoutSec int32) (string, error) {
	sourceURL = strings.TrimSpace(sourceURL)
	if sourceURL == "" {
		return "", fmt.Errorf("sync url is required")
	}
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	eng := engine.NewEngine()
	defer eng.Close()

	res, err := eng.SyncRules(ctx, sourceURL, rulesDir)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]any{
		"saved":   res.Saved,
		"skipped": res.Skipped,
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ResetBreaker clears failure cooldown state for sourceID (or all sources when sourceID is empty).
func ResetBreaker(cacheDir, sourceID string) error {
	cb := engine.LoadCircuitBreaker(cacheDir)
	cb.Reset(strings.TrimSpace(sourceID))
	return cb.Save()
}
