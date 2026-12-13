package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultFeedScanCap = 500

type SourceError struct {
	SourceID string `json:"source_id"`
	Err      string `json:"error"`
}

type SearchReport struct {
	Items       []Item        `json:"items"`
	DroppedDead int           `json:"dropped_dead,omitempty"`
	Warnings    []SourceError `json:"warnings,omitempty"`
	Errors      []SourceError `json:"errors,omitempty"`
}

var (
	fallbackVerRe = regexp.MustCompile(`(?i)\bv?(\d+\.\d+(?:\.\d+){0,2}(?:-[0-9a-z.-]+)?)\b`)
	nonAlnumRe    = regexp.MustCompile(`[^a-z0-9\p{Han}]+`)
	verTokenRe    = regexp.MustCompile(`\d+|[a-zA-Z]+`)
)

// SearchRequest configures a complete end-to-end search, optional liveness probe, and truncation.
type SearchRequest struct {
	Rules         []*CompiledRule
	Feeds         []FeedSource
	CacheDir      string
	Query         SearchQuery
	Concurrency   int
	Limit         int
	CheckLinks    bool
	SearchTimeout time.Duration
	CheckTimeout  time.Duration
}

// RunSearch executes SearchAll, optional batched link probing (with an independent timeout),
// and result truncation in one shared pipeline used by CLI, MCP, and Mobile.
func (e *Engine) RunSearch(ctx context.Context, req SearchRequest) SearchReport {
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 6
	}
	searchTimeout := req.SearchTimeout
	if searchTimeout <= 0 {
		searchTimeout = 25 * time.Second
	}
	checkTimeout := req.CheckTimeout
	if checkTimeout <= 0 {
		checkTimeout = 15 * time.Second
	}

	searchCtx, cancelSearch := context.WithTimeout(ctx, searchTimeout)
	report := e.SearchAll(searchCtx, req.Rules, req.Feeds, req.CacheDir, req.Query, concurrency, 0)
	cancelSearch()

	if ctx.Err() != nil {
		if report.Items == nil {
			report.Items = []Item{}
		}
		return report
	}

	if req.CheckLinks && len(report.Items) > 0 {
		probeCtx, cancelProbe := context.WithTimeout(ctx, checkTimeout)
		alive, dropped := e.FilterAliveLimit(probeCtx, report.Items, concurrency, req.Limit)
		cancelProbe()
		report.Items = alive
		report.DroppedDead = dropped
	} else if req.Limit > 0 && len(report.Items) > req.Limit {
		report.Items = report.Items[:req.Limit]
	}
	if report.Items == nil {
		report.Items = []Item{}
	}
	return report
}

func (e *Engine) SearchAll(
	ctx context.Context,
	rules []*CompiledRule,
	feeds []FeedSource,
	cacheDir string,
	q SearchQuery,
	concurrency int,
	feedScanCap int,
) SearchReport {
	if concurrency <= 0 {
		concurrency = 6
	}
	if feedScanCap <= 0 {
		feedScanCap = defaultFeedScanCap
	}
	sem := make(chan struct{}, concurrency)

	var breaker *CircuitBreaker
	if !e.disableBreaker && cacheDir != "" {
		breaker = LoadCircuitBreaker(cacheDir)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		all      []Item
		srcWarns []SourceError
		srcErrs  []SourceError
	)
	for _, w := range e.initWarnings {
		srcWarns = append(srcWarns, SourceError{SourceID: "engine", Err: w})
	}

	dispatch := func(sourceID, breakerKey string, fn func() ([]Item, []string, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, rem, fails := breaker.Allow(breakerKey, time.Now()); !ok {
				mu.Lock()
				srcWarns = append(srcWarns, SourceError{
					SourceID: sourceID,
					Err:      fmt.Sprintf("circuit open: skipped for %s after %d consecutive failures", rem.Round(time.Second), fails),
				})
				mu.Unlock()
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				srcErrs = append(srcErrs, SourceError{SourceID: sourceID, Err: ctx.Err().Error()})
				mu.Unlock()
				return
			}

			items, warns, err := fn()
			mu.Lock()
			defer mu.Unlock()
			for _, w := range warns {
				srcWarns = append(srcWarns, SourceError{SourceID: sourceID, Err: w})
			}
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					breaker.RecordFailure(breakerKey, time.Now())
				}
				srcErrs = append(srcErrs, SourceError{SourceID: sourceID, Err: err.Error()})
				return
			}
			breaker.RecordSuccess(breakerKey)
			all = append(all, items...)
		}()
	}

	for _, r := range rules {
		rule := r
		dispatch(rule.Raw.ID, rule.Raw.ID, func() ([]Item, []string, error) {
			return e.ExecuteWithWarnings(ctx, rule, q)
		})
	}

	for _, f := range feeds {
		feed := f
		id := firstNonEmpty(feed.ID, feed.Name)
		breakerKey := "feed:" + firstNonEmpty(id, feedCacheKey(feed.URL))
		dispatch(firstNonEmpty(id, feed.URL), breakerKey, func() ([]Item, []string, error) {
			return e.SearchFeedWithWarnings(ctx, feed, cacheDir, q, feedScanCap)
		})
	}

	wg.Wait()
	_ = breaker.Save()

	wantPlatform := normalizePlatformName(q.Platform)
	if wantPlatform != "" {
		filtered := all[:0]
		for _, it := range all {
			if matchesPlatform(it.Platforms, wantPlatform) {
				filtered = append(filtered, it)
			}
		}
		all = filtered
	}

	sort.Slice(srcWarns, func(i, j int) bool {
		if srcWarns[i].SourceID != srcWarns[j].SourceID {
			return srcWarns[i].SourceID < srcWarns[j].SourceID
		}
		return srcWarns[i].Err < srcWarns[j].Err
	})
	sort.Slice(srcErrs, func(i, j int) bool {
		return srcErrs[i].SourceID < srcErrs[j].SourceID
	})

	merged := DeduplicateAndRank(all, q.Query)
	return SearchReport{
		Items:    merged,
		Warnings: srcWarns,
		Errors:   srcErrs,
	}
}

func DeduplicateAndRank(items []Item, query string) []Item {
	index := make(map[string]int, len(items))
	out := make([]Item, 0, len(items))

	for _, it := range items {
		if it.Version == "" {
			if m := fallbackVerRe.FindStringSubmatch(it.Title); len(m) > 1 {
				it.Version = m[1]
			}
		}
		if len(it.Sources) == 0 && it.SourceID != "" {
			it.Sources = []string{it.SourceID}
		}
		it.Platforms = normalizePlatformSlice(it.Platforms)
		it.Arch = normalizeLowerSlice(it.Arch)
		it.SHA256 = strings.ToLower(strings.TrimSpace(it.SHA256))

		key := dedupKey(it)
		if pos, exists := index[key]; exists {
			out[pos] = mergeItems(out[pos], it)
		} else {
			index[key] = len(out)
			out = append(out, cloneItem(it))
		}
	}

	qLow := strings.ToLower(strings.TrimSpace(query))
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := matchRelevance(out[i].Title, qLow), matchRelevance(out[j].Title, qLow)
		if ri != rj {
			return ri > rj
		}
		if cmp := CompareVersion(out[i].Version, out[j].Version); cmp != 0 {
			return cmp > 0
		}
		if c := compareTimePtr(out[i].PublishedAt, out[j].PublishedAt); c != 0 {
			return c > 0
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})

	return out
}

func cloneItem(it Item) Item {
	cp := it
	if len(it.Sources) > 0 {
		cp.Sources = append([]string(nil), it.Sources...)
	}
	if len(it.Platforms) > 0 {
		cp.Platforms = append([]string(nil), it.Platforms...)
	}
	if len(it.Arch) > 0 {
		cp.Arch = append([]string(nil), it.Arch...)
	}
	if len(it.URIs) > 0 {
		cp.URIs = append([]string(nil), it.URIs...)
	}
	if len(it.Tags) > 0 {
		cp.Tags = append([]string(nil), it.Tags...)
	}
	if len(it.Extra) > 0 {
		cp.Extra = make(map[string]string, len(it.Extra))
		for k, v := range it.Extra {
			cp.Extra[k] = v
		}
	}
	return cp
}

func compareTimePtr(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a != nil && b == nil:
		return 1
	case a == nil && b != nil:
		return -1
	case a.After(*b):
		return 1
	case b.After(*a):
		return -1
	default:
		return 0
	}
}

func dedupKey(it Item) string {
	if len(it.SHA256) == 64 {
		return "sha256:" + it.SHA256
	}
	cleanTitle := fallbackVerRe.ReplaceAllString(it.Title, "")
	normTitle := nonAlnumRe.ReplaceAllString(strings.ToLower(cleanTitle), "")
	normVer := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(it.Version), "v"))
	targetSig := sortedJoin(it.Platforms) + "/" + sortedJoin(it.Arch)

	if normTitle != "" && normVer != "" {
		return "nv:" + normTitle + "|" + normVer + "|" + targetSig
	}
	if it.PageURL != "" {
		return "url:" + strings.ToLower(strings.TrimRight(it.PageURL, "/")) + "|" + targetSig
	}
	if normTitle != "" {
		return "t:" + normTitle + "|" + targetSig
	}
	return "raw:" + strings.ToLower(strings.TrimSpace(it.Title)) + "|" + targetSig
}

func sortedJoin(in []string) string {
	if len(in) == 0 {
		return ""
	}
	cp := append([]string(nil), in...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

func mergeItems(a, b Item) Item {
	a.Sources = appendUnique(a.Sources, b.Sources...)
	a.URIs = appendUnique(a.URIs, b.URIs...)
	a.Platforms = appendUnique(a.Platforms, b.Platforms...)
	a.Arch = appendUnique(a.Arch, b.Arch...)
	a.Tags = appendUnique(a.Tags, b.Tags...)

	if a.Version == "" {
		a.Version = b.Version
	}
	if a.SHA256 == "" {
		a.SHA256 = b.SHA256
	}
	if a.PageURL == "" {
		a.PageURL = b.PageURL
	}
	if a.Description == "" {
		a.Description = b.Description
	}
	if a.SizeBytes == 0 && b.SizeBytes > 0 {
		a.SizeBytes = b.SizeBytes
		a.SizeRaw = b.SizeRaw
	}
	if compareTimePtr(b.PublishedAt, a.PublishedAt) > 0 {
		a.PublishedAt = b.PublishedAt
	}
	if b.Score > a.Score {
		a.Score = b.Score
	}
	a.Stale = a.Stale && b.Stale
	if len(b.Extra) > 0 {
		if a.Extra == nil {
			a.Extra = make(map[string]string, len(b.Extra))
		}
		for k, v := range b.Extra {
			if _, exists := a.Extra[k]; !exists {
				a.Extra[k] = v
			}
		}
	}
	return a
}

func appendUnique(dst []string, items ...string) []string {
	if len(items) == 0 {
		return dst
	}
	// Fast linear path avoids map allocation for typical small slices (platforms/arch/sources/URIs).
	if len(dst)+len(items) <= 16 {
		for _, v := range items {
			if v == "" {
				continue
			}
			found := false
			for _, cur := range dst {
				if cur == v {
					found = true
					break
				}
			}
			if !found {
				dst = append(dst, v)
			}
		}
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(items))
	for _, v := range dst {
		seen[v] = struct{}{}
	}
	for _, v := range items {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			dst = append(dst, v)
		}
	}
	return dst
}

func matchRelevance(title, qLow string) int {
	if qLow == "" {
		return 0
	}
	tLow := strings.ToLower(title)
	if tLow == qLow {
		return 4
	}
	if strings.HasPrefix(tLow, qLow) {
		return 3
	}
	if strings.Contains(tLow, qLow) {
		return 2
	}
	return 1
}

func CompareVersion(a, b string) int {
	a = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "v")
	b = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(b)), "v")
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}

	aCore, aPre, _ := strings.Cut(a, "-")
	bCore, bPre, _ := strings.Cut(b, "-")

	if c := compareTokenSeq(verTokenRe.FindAllString(aCore, -1), verTokenRe.FindAllString(bCore, -1)); c != 0 {
		return c
	}
	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	return compareTokenSeq(verTokenRe.FindAllString(aPre, -1), verTokenRe.FindAllString(bPre, -1))
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareDecimalStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) > len(b) {
			return 1
		}
		return -1
	}
	if a == b {
		return 0
	}
	if a > b {
		return 1
	}
	return -1
}

func compareTokenSeq(ta, tb []string) int {
	maxLen := len(ta)
	if len(tb) > maxLen {
		maxLen = len(tb)
	}
	for i := 0; i < maxLen; i++ {
		var sa, sb string
		if i < len(ta) {
			sa = ta[i]
		}
		if i < len(tb) {
			sb = tb[i]
		}
		if sa == sb {
			continue
		}
		if sa == "" {
			sa = "0"
		}
		if sb == "" {
			sb = "0"
		}
		if sa == sb {
			continue
		}
		da, db := isAllDigits(sa), isAllDigits(sb)
		switch {
		case da && db:
			if c := compareDecimalStrings(sa, sb); c != 0 {
				return c
			}
		case da:
			return 1
		case db:
			return -1
		default:
			if sa > sb {
				return 1
			}
			return -1
		}
	}
	return 0
}
