package ui

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pkgdex/internal/engine"
)

//go:embed static/*
var staticFS embed.FS

// Config configures the embedded local desktop web UI server.
type Config struct {
	RulesDir       string
	FeedsPath      string
	WatchlistPath  string
	CacheDir       string
	DownloadDir    string
	AllowPrivateIP bool
	DisableBreaker bool
	AllowedEnv     []string
}

type Server struct {
	cfg       Config
	token     string
	dl        *DownloadManager
	stateMu   sync.Mutex
	indexHTML []byte
	mux       *http.ServeMux
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.RulesDir == "" {
		cfg.RulesDir = "./rules"
	}
	if cfg.FeedsPath == "" {
		cfg.FeedsPath = "./feeds.json"
	}
	if cfg.WatchlistPath == "" {
		cfg.WatchlistPath = "./watchlist.json"
	}
	if cfg.CacheDir == "" {
		cfg.CacheDir = filepath.Join(os.TempDir(), "pkgdex-cache")
	}
	if cfg.DownloadDir == "" {
		cfg.DownloadDir = "./downloads"
	}

	rawHTML, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}
	token := randomHex(24)
	injected := strings.Replace(
		string(rawHTML),
		"__PKGDEX_TOKEN__",
		token,
		1,
	)
	injected = strings.Replace(injected, "__PKGDEX_VERSION__", engine.Version, 1)

	engOpts := engine.Options{
		AllowPrivateIP: cfg.AllowPrivateIP,
		DisableBreaker: cfg.DisableBreaker,
		AllowedEnv:     cfg.AllowedEnv,
	}

	s := &Server{
		cfg:       cfg,
		token:     token,
		dl:        NewDownloadManager(cfg.DownloadDir, engOpts),
		indexHTML: []byte(injected),
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// Token returns the per-session CSRF/API token required for API requests.
func (s *Server) Token() string {
	return s.token
}

func (s *Server) Close() {
	if s.dl != nil {
		s.dl.Shutdown()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	sub, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(s.indexHTML)
	})
	s.mux.Handle("/static/", http.StripPrefix("/static/", fileServer))

	s.mux.HandleFunc("/api/info", s.requireToken(s.handleInfo))
	s.mux.HandleFunc("/api/search", s.requireToken(s.handleSearch))
	s.mux.HandleFunc("/api/sources", s.requireToken(s.handleSources))
	s.mux.HandleFunc("/api/sources/feed", s.requireToken(s.handleFeedMutation))
	s.mux.HandleFunc("/api/sources/sync", s.requireToken(s.handleSyncRules))
	s.mux.HandleFunc("/api/sources/breaker/reset", s.requireToken(s.handleBreakerReset))
	s.mux.HandleFunc("/api/rules/content", s.requireToken(s.handleRuleContent))
	s.mux.HandleFunc("/api/validate", s.requireToken(s.handleValidate))
	s.mux.HandleFunc("/api/debug", s.requireToken(s.handleDebug))
	s.mux.HandleFunc("/api/watchlist", s.requireToken(s.handleWatchlist))
	s.mux.HandleFunc("/api/watchlist/check", s.requireToken(s.handleWatchlistCheck))
	s.mux.HandleFunc("/api/watchlist/mark", s.requireToken(s.handleWatchlistMark))
	s.mux.HandleFunc("/api/downloads", s.requireToken(s.handleDownloads))
	s.mux.HandleFunc("/api/downloads/cancel", s.requireToken(s.handleDownloadCancel))
	s.mux.HandleFunc("/api/backup", s.requireToken(s.handleBackup))
	s.mux.HandleFunc("/api/events", s.requireTokenAllowQuery(s.handleEvents))
}

func (s *Server) isTokenValid(r *http.Request, allowQuery bool) bool {
	got := strings.TrimSpace(r.Header.Get("X-Pkgdex-Token"))
	if got == "" && allowQuery {
		got = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if len(got) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return s.wrapToken(next, false)
}

func (s *Server) requireTokenAllowQuery(next http.HandlerFunc) http.HandlerFunc {
	return s.wrapToken(next, true)
}

func (s *Server) wrapToken(next http.HandlerFunc, allowQuery bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isTokenValid(r, allowQuery) {
			writeJSONError(w, http.StatusForbidden, "invalid or missing session token")
			return
		}
		next(w, r)
	}
}

func (s *Server) newEngine(noBreaker bool) *engine.Engine {
	return engine.NewEngineWithOptions(engine.Options{
		AllowPrivateIP: s.cfg.AllowPrivateIP,
		DisableBreaker: s.cfg.DisableBreaker || noBreaker,
		AllowedEnv:     s.cfg.AllowedEnv,
	})
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rules, _, _ := s.loadValidRules()
	feeds, _ := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	watch, _ := engine.LoadWatchlist(s.cfg.WatchlistPath)
	updates := 0
	for _, it := range watch {
		if it.Status == engine.WatchStatusUpdateAvailable {
			updates++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          engine.Version,
		"rules_count":      len(rules),
		"feeds_count":      len(feeds),
		"watch_count":      len(watch),
		"updates_count":    updates,
		"active_downloads": s.dl.ActiveCount(),
		"rules_dir":        s.cfg.RulesDir,
		"download_dir":     s.cfg.DownloadDir,
	})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Query     string `json:"query"`
		Platform  string `json:"platform"`
		Limit     int    `json:"limit"`
		Check     bool   `json:"check"`
		NoBreaker bool   `json:"no_breaker"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.Query == "" {
		writeJSONError(w, http.StatusBadRequest, "query is required")
		return
	}
	if req.Limit <= 0 || req.Limit > 200 {
		req.Limit = 40
	}

	rules, ruleErrors, err := s.loadValidRules()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load rules: %v", err))
		return
	}
	feeds, err := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load feeds: %v", err))
		return
	}
	if len(rules) == 0 && len(feeds) == 0 {
		if len(ruleErrors) > 0 {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("no valid rules loaded (%s: %s)", ruleErrors[0].SourceID, ruleErrors[0].Err))
			return
		}
		writeJSONError(w, http.StatusBadRequest, "no rules or feeds configured")
		return
	}

	start := time.Now()
	eng := s.newEngine(req.NoBreaker)
	defer eng.Close()

	report := eng.RunSearch(r.Context(), engine.SearchRequest{
		Rules:         rules,
		Feeds:         feeds,
		CacheDir:      s.cfg.CacheDir,
		Query:         engine.SearchQuery{Query: req.Query, Platform: req.Platform},
		Concurrency:   6,
		Limit:         req.Limit,
		CheckLinks:    req.Check,
		SearchTimeout: 25 * time.Second,
		CheckTimeout:  15 * time.Second,
	})
	if len(ruleErrors) > 0 {
		report.Errors = append(report.Errors, ruleErrors...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report":     report,
		"elapsed_ms": time.Since(start).Milliseconds(),
	})
}

// loadValidRules compiles each YAML rule independently so one broken file does not disable other rules in the UI.
func (s *Server) loadValidRules() ([]*engine.CompiledRule, []engine.SourceError, error) {
	entries, err := os.ReadDir(s.cfg.RulesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var (
		rules   []*engine.CompiledRule
		errs    []engine.SourceError
		seenIDs = make(map[string]string)
	)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		cr, rerr := engine.LoadRuleFile(filepath.Join(s.cfg.RulesDir, entry.Name()))
		if rerr != nil {
			errs = append(errs, engine.SourceError{SourceID: entry.Name(), Err: rerr.Error()})
			continue
		}
		if prev, dup := seenIDs[cr.Raw.ID]; dup {
			errs = append(errs, engine.SourceError{
				SourceID: entry.Name(),
				Err:      fmt.Sprintf("duplicate rule id %q (already defined in %s)", cr.Raw.ID, prev),
			})
			continue
		}
		seenIDs[cr.Raw.ID] = entry.Name()
		rules = append(rules, cr)
	}
	return rules, errs, nil
}

type ruleListItem struct {
	File         string `json:"file"`
	ID           string `json:"id"`
	Name         string `json:"name"`
	ResponseType string `json:"response_type"`
	Method       string `json:"method"`
	Mirrors      int    `json:"mirrors"`
	HasDetail    bool   `json:"has_detail"`
	Valid        bool   `json:"valid"`
	Error        string `json:"error,omitempty"`
}

func (s *Server) listRuleDetails() ([]ruleListItem, error) {
	entries, err := os.ReadDir(s.cfg.RulesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ruleListItem{}, nil
		}
		return nil, err
	}
	out := make([]ruleListItem, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		full := filepath.Join(s.cfg.RulesDir, entry.Name())
		cr, err := engine.LoadRuleFile(full)
		if err != nil {
			out = append(out, ruleListItem{
				File:  entry.Name(),
				ID:    strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())),
				Name:  entry.Name(),
				Valid: false,
				Error: err.Error(),
			})
			continue
		}
		out = append(out, ruleListItem{
			File:         entry.Name(),
			ID:           cr.Raw.ID,
			Name:         cr.Raw.Name,
			ResponseType: cr.Raw.Search.ResponseType,
			Method:       cr.Method,
			Mirrors:      len(cr.Raw.Links),
			HasDetail:    cr.Detail != nil,
			Valid:        true,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rules, err := s.listRuleDetails()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	feeds, err := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if feeds == nil {
		feeds = []engine.FeedSource{}
	}
	cb := engine.LoadCircuitBreaker(s.cfg.CacheDir)
	breaker := cb.Snapshot(time.Now())
	if breaker == nil {
		breaker = []engine.BreakerStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":   rules,
		"feeds":   feeds,
		"breaker": breaker,
	})
}

func (s *Server) handleFeedMutation(w http.ResponseWriter, r *http.Request) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	feeds, err := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	switch r.Method {
	case http.MethodPost:
		var req engine.FeedSource
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.URL = strings.TrimSpace(req.URL)
		req.Name = strings.TrimSpace(req.Name)
		req.ID = strings.TrimSpace(req.ID)
		if !isHTTPFeedURL(req.URL) {
			writeJSONError(w, http.StatusBadRequest, "feed url must use http:// or https://")
			return
		}
		if req.CacheTTL != "" {
			if d, derr := time.ParseDuration(req.CacheTTL); derr != nil || d < 0 {
				writeJSONError(w, http.StatusBadRequest, "invalid cache_ttl")
				return
			}
		} else {
			req.CacheTTL = "6h"
		}
		if req.ID == "" {
			req.ID = engine.NormalizeWatchID(req.Name)
		}
		if req.Name == "" {
			req.Name = req.ID
		}
		for _, f := range feeds {
			if strings.EqualFold(f.URL, req.URL) {
				writeJSONError(w, http.StatusConflict, "feed URL already exists")
				return
			}
		}
		feeds = append(feeds, req)
		if err := engine.SaveFeedsFile(s.cfg.FeedsPath, feeds); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"feeds": feeds})

	case http.MethodDelete:
		target := strings.TrimSpace(r.URL.Query().Get("url"))
		if target == "" {
			target = strings.TrimSpace(r.URL.Query().Get("id"))
		}
		if target == "" {
			writeJSONError(w, http.StatusBadRequest, "url or id query param is required")
			return
		}
		next := make([]engine.FeedSource, 0, len(feeds))
		for _, f := range feeds {
			if f.URL == target || f.ID == target {
				continue
			}
			next = append(next, f)
		}
		if err := engine.SaveFeedsFile(s.cfg.FeedsPath, next); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"feeds": next})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleSyncRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	eng := s.newEngine(true)
	defer eng.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := eng.SyncRules(ctx, strings.TrimSpace(req.URL), s.cfg.RulesDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"saved":   res.Saved,
		"skipped": res.Skipped,
	})
}

func (s *Server) handleBreakerReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		SourceID string `json:"source_id"`
	}
	_ = decodeJSONBody(r, &req)
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	cb := engine.LoadCircuitBreaker(s.cfg.CacheDir)
	cb.Reset(strings.TrimSpace(req.SourceID))
	if err := cb.Save(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"breaker": cb.Snapshot(time.Now())})
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rules, rerr := engine.LoadRulesDir(s.cfg.RulesDir, true)
	feeds, ferr := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	if rerr != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rules: %v", rerr))
		return
	}
	if ferr != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("feeds: %v", ferr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"rules_count": len(rules),
		"feeds_count": len(feeds),
	})
}

func (s *Server) handleDebug(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		RuleFile string `json:"rule_file"`
		Query    string `json:"query"`
		Platform string `json:"platform"`
		Rows     int    `json:"rows"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.RuleFile == "" || req.Query == "" {
		writeJSONError(w, http.StatusBadRequest, "rule_file and query are required")
		return
	}
	if req.Rows <= 0 {
		req.Rows = 3
	}
	if req.Rows > 15 {
		req.Rows = 15
	}

	safePath, err := resolveRuleInDir(s.cfg.RulesDir, req.RuleFile)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule, err := engine.LoadRuleFile(safePath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	eng := s.newEngine(true)
	defer eng.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rep, err := eng.ExecuteDebug(ctx, rule, engine.SearchQuery{Query: req.Query, Platform: req.Platform}, req.Rows)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleWatchlist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []engine.WatchEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": list})

	case http.MethodPost:
		var req engine.WatchEntry
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Query = strings.TrimSpace(req.Query)
		if req.Query == "" {
			req.Query = req.Name
		}
		if req.Name == "" {
			req.Name = req.Query
		}
		if req.Query == "" {
			writeJSONError(w, http.StatusBadRequest, "name or query is required")
			return
		}
		if req.ID == "" {
			req.ID = engine.NormalizeWatchID(req.Name)
		}
		if req.Status == "" {
			req.Status = engine.WatchStatusUnchecked
		}

		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		list, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		replaced := false
		for i := range list {
			if strings.EqualFold(list[i].ID, req.ID) {
				list[i] = req
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, req)
		}
		if err := engine.SaveWatchlist(s.cfg.WatchlistPath, list); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": list})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "id query param is required")
			return
		}
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		list, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		next := make([]engine.WatchEntry, 0, len(list))
		for _, it := range list {
			if !strings.EqualFold(it.ID, id) {
				next = append(next, it)
			}
		}
		if err := engine.SaveWatchlist(s.cfg.WatchlistPath, next); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": next})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleWatchlistCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rules, _, err := s.loadValidRules()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	feeds, err := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.stateMu.Lock()
	list, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
	s.stateMu.Unlock()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	eng := s.newEngine(false)
	defer eng.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	checked := eng.CheckWatchlist(ctx, rules, feeds, s.cfg.CacheDir, list, 4)

	checkedByID := make(map[string]engine.WatchEntry, len(checked))
	for _, entry := range checked {
		checkedByID[strings.ToLower(entry.ID)] = entry
	}

	s.stateMu.Lock()
	current, loadErr := engine.LoadWatchlist(s.cfg.WatchlistPath)
	if loadErr == nil {
		for i := range current {
			upd, ok := checkedByID[strings.ToLower(current[i].ID)]
			if !ok {
				continue
			}
			current[i].CheckedAt = upd.CheckedAt
			current[i].LastError = upd.LastError
			if upd.Status == engine.WatchStatusError {
				current[i].Status = engine.WatchStatusError
				continue
			}
			current[i].LatestTitle = upd.LatestTitle
			current[i].LatestVersion = upd.LatestVersion
			current[i].LatestURL = upd.LatestURL
			current[i].LatestURIs = upd.LatestURIs
			current[i].LatestSHA256 = upd.LatestSHA256
			if upd.LatestVersion == "" {
				current[i].Status = engine.WatchStatusUpToDate
			} else if current[i].CurrentVersion == "" || engine.CompareVersion(upd.LatestVersion, current[i].CurrentVersion) > 0 {
				current[i].Status = engine.WatchStatusUpdateAvailable
			} else {
				current[i].Status = engine.WatchStatusUpToDate
			}
		}
		err = engine.SaveWatchlist(s.cfg.WatchlistPath, current)
		checked = current
	} else {
		err = loadErr
	}
	s.stateMu.Unlock()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": checked})
}

func (s *Server) handleWatchlistMark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID      string `json:"id"`
		Version string `json:"version"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	list, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	found := false
	for i := range list {
		if strings.EqualFold(list[i].ID, strings.TrimSpace(req.ID)) {
			ver := strings.TrimSpace(req.Version)
			if ver == "" {
				ver = list[i].LatestVersion
			}
			list[i].CurrentVersion = ver
			list[i].Status = engine.WatchStatusUpToDate
			found = true
			break
		}
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "watch entry not found")
		return
	}
	if err := engine.SaveWatchlist(s.cfg.WatchlistPath, list); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": list})
}

func (s *Server) handleDownloads(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"tasks": s.dl.List()})

	case http.MethodPost:
		var req struct {
			Title       string   `json:"title"`
			URIs        []string `json:"uris"`
			URL         string   `json:"url"`
			Filename    string   `json:"filename"`
			SHA256      string   `json:"sha256"`
			ChecksumURL string   `json:"checksum_url"`
			Connections int      `json:"connections"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		uris := req.URIs
		if len(uris) == 0 && strings.TrimSpace(req.URL) != "" {
			uris = []string{req.URL}
		}
		task, err := s.dl.Start(req.Title, uris, req.Filename, req.SHA256, req.ChecksumURL, req.Connections)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, task)

	case http.MethodDelete:
		n := s.dl.ClearFinished()
		writeJSON(w, http.StatusOK, map[string]any{"cleared": n, "tasks": s.dl.List()})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleDownloadCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"canceled": s.dl.Cancel(req.ID)})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.dl.Subscribe()
	defer s.dl.Unsubscribe(ch)

	// Send immediate initial downloads snapshot.
	if b, err := json.Marshal(sseEvent{Type: "downloads_snapshot", Data: s.dl.List()}); err == nil {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.dl.Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleRuleContent(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		file := strings.TrimSpace(r.URL.Query().Get("file"))
		safePath, err := resolveRuleInDir(s.cfg.RulesDir, file)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		data, err := os.ReadFile(safePath)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"file":    filepath.Base(safePath),
			"content": string(data),
		})

	case http.MethodPut, http.MethodPost:
		var req struct {
			File    string `json:"file"`
			Content string `json:"content"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.TrimSpace(req.Content) == "" {
			writeJSONError(w, http.StatusBadRequest, "rule YAML content is required")
			return
		}
		s.stateMu.Lock()
		savedFile, cr, err := engine.SaveRuleContent(s.cfg.RulesDir, req.File, []byte(req.Content))
		s.stateMu.Unlock()
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"file":       savedFile,
			"id":         cr.Raw.ID,
			"name":       cr.Raw.Name,
			"has_detail": cr.Detail != nil,
		})

	case http.MethodDelete:
		file := strings.TrimSpace(r.URL.Query().Get("file"))
		safePath, err := resolveRuleInDir(s.cfg.RulesDir, file)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.stateMu.Lock()
		err = os.Remove(safePath)
		s.stateMu.Unlock()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": filepath.Base(safePath)})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type backupBundle struct {
	Version    string              `json:"version"`
	ExportedAt time.Time           `json:"exported_at"`
	Feeds      []engine.FeedSource `json:"feeds"`
	Watchlist  []engine.WatchEntry `json:"watchlist"`
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		feeds, err := engine.LoadFeedsFile(s.cfg.FeedsPath, false)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		watch, err := engine.LoadWatchlist(s.cfg.WatchlistPath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if feeds == nil {
			feeds = []engine.FeedSource{}
		}
		if watch == nil {
			watch = []engine.WatchEntry{}
		}
		writeJSON(w, http.StatusOK, backupBundle{
			Version:    engine.Version,
			ExportedAt: time.Now().UTC(),
			Feeds:      feeds,
			Watchlist:  watch,
		})

	case http.MethodPost:
		var bundle backupBundle
		if err := decodeJSONBody(r, &bundle); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		for i := range bundle.Feeds {
			bundle.Feeds[i].URL = strings.TrimSpace(bundle.Feeds[i].URL)
			if !isHTTPFeedURL(bundle.Feeds[i].URL) {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("feeds[%d]: url must use http:// or https://", i))
				return
			}
			if ttl := strings.TrimSpace(bundle.Feeds[i].CacheTTL); ttl != "" {
				if d, derr := time.ParseDuration(ttl); derr != nil || d < 0 {
					writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("feeds[%d]: invalid cache_ttl", i))
					return
				}
			}
		}
		for i := range bundle.Watchlist {
			bundle.Watchlist[i].Name = strings.TrimSpace(bundle.Watchlist[i].Name)
			bundle.Watchlist[i].Query = strings.TrimSpace(bundle.Watchlist[i].Query)
			if bundle.Watchlist[i].Query == "" {
				bundle.Watchlist[i].Query = bundle.Watchlist[i].Name
			}
			if bundle.Watchlist[i].Name == "" {
				bundle.Watchlist[i].Name = bundle.Watchlist[i].Query
			}
			if bundle.Watchlist[i].Query == "" {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("watchlist[%d]: name or query is required", i))
				return
			}
			if bundle.Watchlist[i].ID == "" {
				bundle.Watchlist[i].ID = engine.NormalizeWatchID(bundle.Watchlist[i].Name)
			}
			if bundle.Watchlist[i].Status == "" {
				bundle.Watchlist[i].Status = engine.WatchStatusUnchecked
			}
		}

		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		if bundle.Feeds != nil {
			if err := engine.SaveFeedsFile(s.cfg.FeedsPath, bundle.Feeds); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		if bundle.Watchlist != nil {
			if err := engine.SaveWatchlist(s.cfg.WatchlistPath, bundle.Watchlist); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"feeds_count":     len(bundle.Feeds),
			"watchlist_count": len(bundle.Watchlist),
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func resolveRuleInDir(baseDir, ruleFile string) (string, error) {
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	baseReal := baseAbs
	if resolved, rerr := filepath.EvalSymlinks(baseAbs); rerr == nil {
		baseReal = resolved
	}
	clean := strings.TrimSpace(ruleFile)
	if clean == "" || strings.Contains(clean, "..") || filepath.IsAbs(clean) {
		return "", errors.New("rule_file must be a relative filename inside rules directory")
	}
	ext := strings.ToLower(filepath.Ext(clean))
	if ext != ".yaml" && ext != ".yml" {
		return "", errors.New("rule_file must end with .yaml or .yml")
	}
	targetAbs, err := filepath.Abs(filepath.Join(baseAbs, clean))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	sepPrefix := ".." + string(filepath.Separator)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, sepPrefix) {
		return "", errors.New("rule_file escapes rules directory")
	}
	targetReal, err := filepath.EvalSymlinks(targetAbs)
	if err != nil {
		return "", err
	}
	relReal, err := filepath.Rel(baseReal, targetReal)
	if err != nil || relReal == "." || relReal == ".." || strings.HasPrefix(relReal, sepPrefix) {
		return "", errors.New("rule_file symlink escapes rules directory")
	}
	st, err := os.Stat(targetReal)
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", errors.New("rule_file must be a regular file, not a directory")
	}
	return targetReal, nil
}

func isHTTPFeedURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid json body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
