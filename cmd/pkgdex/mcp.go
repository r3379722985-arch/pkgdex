package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"pkgdex/internal/engine"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type mcpConfig struct {
	RulesDir       string
	FeedsPath      string
	WatchlistPath  string
	CacheDir       string
	AllowPrivateIP bool
	DisableBreaker bool
	AllowedEnv     []string
}

func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	defaultCache := filepath.Join(os.TempDir(), "pkgdex-cache")

	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
	feedsPath := fs.String("feeds", "./feeds.json", "path to JSON feeds list")
	watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
	cacheDir := fs.String("cache", defaultCache, "directory for ETag/TTL feed cache")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")
	noBreaker := fs.Bool("no-breaker", false, "disable per-source failure cooldown")
	allowEnvRaw := fs.String("allow-env", "", "comma-separated scoped env vars (ruleID:VAR)")

	if _, _, err := parseFlexibleFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	allowedEnv, err := parseAllowEnv(*allowEnvRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := mcpConfig{
		RulesDir:       *rulesDir,
		FeedsPath:      *feedsPath,
		WatchlistPath:  *watchPath,
		CacheDir:       *cacheDir,
		AllowPrivateIP: *allowPrivate,
		DisableBreaker: *noBreaker,
		AllowedEnv:     allowedEnv,
	}
	if err := serveMCP(ctx, stdin, stdout, cfg); err != nil {
		fmt.Fprintf(stderr, "mcp error: %v\n", err)
		return 1
	}
	return 0
}

func serveMCP(ctx context.Context, in io.Reader, out io.Writer, cfg mcpConfig) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		resp, reply := handleMCPRequest(ctx, req, cfg)
		if reply {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func decodeOptionalJSON(raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func handleMCPRequest(ctx context.Context, req rpcRequest, cfg mcpConfig) (rpcResponse, bool) {
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		proto := "2024-11-05"
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if decodeOptionalJSON(req.Params, &p) == nil && strings.TrimSpace(p.ProtocolVersion) != "" {
			proto = p.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "pkgdex",
					"version": engine.Version,
				},
			},
		}, true

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{
						"name":        "search_packages",
						"description": "Search packages and releases across configured YAML scraping rules, JSON/F-Droid feeds, and RSS/Atom feeds.",
						"annotations": map[string]any{
							"readOnlyHint":    true,
							"destructiveHint": false,
							"idempotentHint":  true,
							"openWorldHint":   true,
						},
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"query":    map[string]any{"type": "string", "description": "Software or package name"},
								"platform": map[string]any{"type": "string", "description": "Optional OS filter (windows, linux, macos, android)"},
								"limit":    map[string]any{"type": "integer", "description": "Max items to return (default 15, max 200)"},
								"check":    map[string]any{"type": "boolean", "description": "Probe links via HEAD/Range to drop dead URLs"},
							},
							"required": []string{"query"},
						},
					},
					{
						"name":        "validate_rules",
						"description": "Validate all YAML rules in the configured rules directory.",
						"annotations": map[string]any{
							"readOnlyHint":    true,
							"destructiveHint": false,
							"idempotentHint":  true,
							"openWorldHint":   false,
						},
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"rules_dir": map[string]any{"type": "string", "description": "Optional subdirectory inside configured rules directory"},
							},
						},
					},
					{
						"name":        "debug_rule",
						"description": "Trace extraction and filter pipeline for a single YAML rule file inside configured rules directory.",
						"annotations": map[string]any{
							"readOnlyHint":    true,
							"destructiveHint": false,
							"idempotentHint":  true,
							"openWorldHint":   true,
						},
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"rule_file": map[string]any{"type": "string", "description": "Relative YAML rule file path inside rules directory"},
								"query":     map[string]any{"type": "string", "description": "Test search query"},
								"platform":  map[string]any{"type": "string", "description": "Optional platform"},
								"rows":      map[string]any{"type": "integer", "description": "Max rows to trace (default 3, max 20)"},
							},
							"required": []string{"rule_file", "query"},
						},
					},
					{
						"name":        "check_updates",
						"description": "Check all tracked packages in watchlist.json for newer releases.",
						"annotations": map[string]any{
							"readOnlyHint":    false,
							"destructiveHint": false,
							"idempotentHint":  true,
							"openWorldHint":   true,
						},
						"inputSchema": map[string]any{
							"type":                 "object",
							"properties":           map[string]any{},
							"additionalProperties": false,
						},
					},
				},
			},
		}, true

	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := decodeOptionalJSON(req.Params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}, true
		}
		if !isKnownMCPTool(call.Name) {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: fmt.Sprintf("Unknown tool: %s", call.Name)}}, true
		}
		text, isErr := executeMCPTool(ctx, call.Name, call.Arguments, cfg)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}, true

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

const (
	maxMCPSearchLimit = 200
	maxMCPDebugRows   = 20
)

func resolveWithinRulesDir(baseDir, userPath string, allowBaseSelf bool) (string, error) {
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("invalid configured rules directory: %w", err)
	}
	canonBase := baseAbs
	if resolved, err := filepath.EvalSymlinks(baseAbs); err == nil {
		canonBase = resolved
	}

	raw := strings.TrimSpace(userPath)
	if raw == "" {
		if allowBaseSelf {
			return canonBase, nil
		}
		return "", errors.New("path is required")
	}

	var cand string
	if filepath.IsAbs(raw) {
		cand = filepath.Clean(raw)
	} else {
		// Accept both paths relative to rulesDir (e.g. "github-repos.yaml") and paths already prefixed with rulesDir.
		absDirect, err := filepath.Abs(raw)
		if err == nil && isPathInside(canonBase, absDirect, allowBaseSelf) {
			cand = absDirect
		} else {
			cand = filepath.Join(canonBase, raw)
		}
	}

	canonCand := cand
	if resolved, err := filepath.EvalSymlinks(cand); err == nil {
		canonCand = resolved
	}
	if !isPathInside(canonBase, canonCand, allowBaseSelf) {
		return "", fmt.Errorf("path %q escapes configured rules directory", userPath)
	}
	return canonCand, nil
}

func isPathInside(base, target string, allowEqual bool) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return allowEqual
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isKnownMCPTool(name string) bool {
	switch name {
	case "search_packages", "validate_rules", "debug_rule", "check_updates":
		return true
	default:
		return false
	}
}

func executeMCPTool(ctx context.Context, name string, rawArgs json.RawMessage, cfg mcpConfig) (string, bool) {
	switch name {
	case "search_packages":
		var args struct {
			Query    string `json:"query"`
			Platform string `json:"platform"`
			Limit    int    `json:"limit"`
			Check    bool   `json:"check"`
		}
		if err := decodeOptionalJSON(rawArgs, &args); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		args.Query = strings.TrimSpace(args.Query)
		if args.Query == "" {
			return "query is required", true
		}
		if args.Limit <= 0 {
			args.Limit = 15
		} else if args.Limit > maxMCPSearchLimit {
			args.Limit = maxMCPSearchLimit
		}
		rules, err := engine.LoadRulesDir(cfg.RulesDir, false)
		if err != nil {
			return fmt.Sprintf("load rules failed: %v", err), true
		}
		feeds, err := engine.LoadFeedsFile(cfg.FeedsPath, false)
		if err != nil {
			return fmt.Sprintf("load feeds failed: %v", err), true
		}
		if len(rules) == 0 && len(feeds) == 0 {
			return "no rules or feeds configured", true
		}

		eng := engine.NewEngineWithOptions(engine.Options{
			AllowPrivateIP: cfg.AllowPrivateIP,
			DisableBreaker: cfg.DisableBreaker,
			AllowedEnv:     cfg.AllowedEnv,
		})
		defer eng.Close()

		report := eng.RunSearch(ctx, engine.SearchRequest{
			Rules:      rules,
			Feeds:      feeds,
			CacheDir:   cfg.CacheDir,
			Query:      engine.SearchQuery{Query: args.Query, Platform: args.Platform},
			Limit:      args.Limit,
			CheckLinks: args.Check,
		})
		b, _ := json.MarshalIndent(report, "", "  ")
		return string(b), false

	case "validate_rules":
		var args struct {
			RulesDir string `json:"rules_dir"`
		}
		if err := decodeOptionalJSON(rawArgs, &args); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		dir, err := resolveWithinRulesDir(cfg.RulesDir, args.RulesDir, true)
		if err != nil {
			return fmt.Sprintf("validation failed: %v", err), true
		}
		rules, err := engine.LoadRulesDir(dir, true)
		if err != nil {
			return fmt.Sprintf("validation failed: %v", err), true
		}
		type summary struct {
			ID           string `json:"id"`
			ResponseType string `json:"response_type"`
			HasDetail    bool   `json:"has_detail"`
		}
		out := make([]summary, 0, len(rules))
		for _, r := range rules {
			out = append(out, summary{
				ID:           r.Raw.ID,
				ResponseType: r.Raw.Search.ResponseType,
				HasDetail:    r.Detail != nil,
			})
		}
		b, _ := json.MarshalIndent(map[string]any{"count": len(out), "rules": out}, "", "  ")
		return string(b), false

	case "debug_rule":
		var args struct {
			RuleFile string `json:"rule_file"`
			Query    string `json:"query"`
			Platform string `json:"platform"`
			Rows     int    `json:"rows"`
		}
		if err := decodeOptionalJSON(rawArgs, &args); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(args.RuleFile) == "" || strings.TrimSpace(args.Query) == "" {
			return "rule_file and query are required", true
		}
		rulePath, err := resolveWithinRulesDir(cfg.RulesDir, args.RuleFile, false)
		if err != nil {
			return fmt.Sprintf("load rule failed: %v", err), true
		}
		if args.Rows <= 0 {
			args.Rows = 3
		} else if args.Rows > maxMCPDebugRows {
			args.Rows = maxMCPDebugRows
		}
		rule, err := engine.LoadRuleFile(rulePath)
		if err != nil {
			return fmt.Sprintf("load rule failed: %v", err), true
		}
		debugCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		eng := engine.NewEngineWithOptions(engine.Options{
			AllowPrivateIP: cfg.AllowPrivateIP,
			AllowedEnv:     cfg.AllowedEnv,
		})
		defer eng.Close()
		rep, err := eng.ExecuteDebug(debugCtx, rule, engine.SearchQuery{Query: args.Query, Platform: args.Platform}, args.Rows)
		if err != nil {
			return fmt.Sprintf("debug failed: %v", err), true
		}
		b, _ := json.MarshalIndent(rep, "", "  ")
		return string(b), false

	case "check_updates":
		watchPath := cfg.WatchlistPath
		if strings.TrimSpace(watchPath) == "" {
			watchPath = "./watchlist.json"
		}
		list, err := engine.LoadWatchlist(watchPath)
		if err != nil {
			return fmt.Sprintf("load watchlist failed: %v", err), true
		}
		rules, err := engine.LoadRulesDir(cfg.RulesDir, false)
		if err != nil {
			return fmt.Sprintf("load rules failed: %v", err), true
		}
		feeds, err := engine.LoadFeedsFile(cfg.FeedsPath, false)
		if err != nil {
			return fmt.Sprintf("load feeds failed: %v", err), true
		}
		eng := engine.NewEngineWithOptions(engine.Options{
			AllowPrivateIP: cfg.AllowPrivateIP,
			DisableBreaker: cfg.DisableBreaker,
			AllowedEnv:     cfg.AllowedEnv,
		})
		defer eng.Close()
		checked := eng.CheckWatchlist(ctx, rules, feeds, cfg.CacheDir, list, 4)
		_ = engine.SaveWatchlist(watchPath, checked)
		b, _ := json.MarshalIndent(map[string]any{"count": len(checked), "entries": checked}, "", "  ")
		return string(b), false

	default:
		return fmt.Sprintf("unknown tool: %s", name), true
	}
}
