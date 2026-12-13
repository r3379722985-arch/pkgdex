package main

import (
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
	"text/tabwriter"
	"time"

	"pkgdex/internal/engine"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "search":
		return runSearch(args[1:], stdout, stderr)
	case "get":
		return runGet(args[1:], stdout, stderr)
	case "sync":
		return runSync(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], os.Stdin, stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "debug":
		return runDebug(args[1:], stdout, stderr)
	case "version", "-v", "-version", "--version":
		fmt.Fprintf(stdout, "pkgdex %s\n", engine.Version)
		return 0
	case "-h", "--help", "help":
		printUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `pkgdex - declarative multi-source package & release meta-indexer

Usage:
  pkgdex search [flags] [--] <query>   Search across YAML rules and JSON feeds
  pkgdex get [flags] <url...>          Download with mirror failover, resume & SHA-256 verify
  pkgdex sync [flags]                  Download & validate YAML rules or a rule manifest
  pkgdex mcp [flags]                   Run stdio MCP (JSON-RPC 2.0) server for AI agents
  pkgdex debug [flags] [--] <query>    Trace rule extraction & filters step-by-step
  pkgdex validate [flags]              Validate YAML rules and/or JSON feeds
  pkgdex version                       Print pkgdex version`)
}

// parseFlexibleFlags allows flags both before and after positional args; '--' terminates flag parsing.
func parseFlexibleFlags(fs *flag.FlagSet, args []string) ([]string, map[string]bool, error) {
	type boolFlagger interface{ IsBoolFlag() bool }

	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			posArgs = append(posArgs, a)
			continue
		}

		flagArgs = append(flagArgs, a)
		if strings.Contains(a, "=") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, nil, err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})
	return append(fs.Args(), posArgs...), setFlags, nil
}

func parseAllowEnv(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		ruleID, varName, ok := strings.Cut(s, ":")
		if !ok || strings.TrimSpace(ruleID) == "" || strings.TrimSpace(varName) == "" {
			return nil, fmt.Errorf("invalid -allow-env entry %q: must use ruleID:VAR format", s)
		}
		out = append(out, strings.TrimSpace(ruleID)+":"+strings.TrimSpace(varName))
	}
	return out, nil
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
	feedsPath := fs.String("feeds", "", "optional path to JSON feeds list to validate")
	pos, setFlags, err := parseFlexibleFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "validation failed: unexpected arguments: %s\n", strings.Join(pos, " "))
		return 2
	}

	if setFlags["feeds"] && !setFlags["rules"] {
		feeds, err := engine.LoadFeedsFile(*feedsPath, true)
		if err != nil {
			fmt.Fprintf(stderr, "validation failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: validated %d feed(s) in %s\n", len(feeds), *feedsPath)
		return 0
	}

	rules, err := engine.LoadRulesDir(*rulesDir, true)
	if err != nil {
		fmt.Fprintf(stderr, "validation failed: %v\n", err)
		return 1
	}
	if len(rules) == 0 {
		fmt.Fprintf(stderr, "validation failed: no .yaml/.yml rules found in %s\n", *rulesDir)
		return 1
	}
	fmt.Fprintf(stdout, "OK: validated %d rule(s) in %s\n", len(rules), *rulesDir)
	for _, r := range rules {
		fmt.Fprintf(stdout, "  - %-24s (%s, %s, %d mirror(s))\n", r.Raw.ID, r.Raw.Search.ResponseType, r.Method, len(r.Raw.Links))
	}
	if setFlags["feeds"] {
		feeds, err := engine.LoadFeedsFile(*feedsPath, true)
		if err != nil {
			fmt.Fprintf(stderr, "validation failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: validated %d feed(s) in %s\n", len(feeds), *feedsPath)
	}
	return 0
}

func runDebug(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("debug", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ruleFile := fs.String("rule", "", "path to a single YAML rule file")
	platform := fs.String("os", "", "target platform")
	rows := fs.Int("rows", 3, "max rows to trace")
	timeout := fs.Duration("timeout", 20*time.Second, "debug request timeout")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs (for local testing)")
	allowEnvRaw := fs.String("allow-env", "", "comma-separated scoped env vars allowed in rule headers (ruleID:VAR)")

	pos, _, err := parseFlexibleFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 || *rows <= 0 {
		fmt.Fprintln(stderr, "error: -timeout and -rows must be positive")
		return 2
	}
	allowedEnv, err := parseAllowEnv(*allowEnvRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	query := strings.TrimSpace(strings.Join(pos, " "))
	if *ruleFile == "" || query == "" {
		fmt.Fprintln(stderr, "usage: pkgdex debug -rule <file.yaml> [-os <os>] [-rows 3] [--] <query>")
		return 2
	}

	rule, err := engine.LoadRuleFile(*ruleFile)
	if err != nil {
		fmt.Fprintf(stderr, "load rule failed: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	eng := engine.NewEngineWithOptions(engine.Options{
		AllowPrivateIP: *allowPrivate,
		AllowedEnv:     allowedEnv,
	})
	defer eng.Close()

	rep, err := eng.ExecuteDebug(ctx, rule, engine.SearchQuery{Query: query, Platform: *platform}, *rows)
	if err != nil {
		fmt.Fprintf(stderr, "debug failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Rule: %s | HTTP %d | %d bytes | %s\n", rep.RuleID, rep.StatusCode, rep.BodyBytes, rep.FinalURL)
	fmt.Fprintf(stdout, "Rows: total=%d, post-limit=%d (showing %d)\n", rep.TotalRows, rep.MatchedRows, len(rep.Rows))
	for _, w := range rep.Warnings {
		fmt.Fprintf(stderr, "Warning: %s\n", w)
	}
	for _, row := range rep.Rows {
		status := "OK"
		if row.SkipReason != "" {
			status = "SKIPPED (" + row.SkipReason + ")"
		}
		fmt.Fprintf(stdout, "\n--- Row #%d [%s] ---\n", row.Index, status)
		for _, f := range row.Fields {
			fmt.Fprintf(stdout, "  %-14s raw=%q -> final=%q", f.Name, f.Raw, f.Final)
			if f.UsedDefault {
				fmt.Fprint(stdout, " [default]")
			}
			fmt.Fprintln(stdout)
			for _, st := range f.Steps {
				fmt.Fprintf(stdout, "                 [%s] %q -> %q\n", st.Filter, st.Before, st.After)
			}
		}
	}
	return 0
}

func runSearch(args []string, stdout, stderr io.Writer) int {
	defaultCache := filepath.Join(os.TempDir(), "pkgdex-cache")

	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
	feedsPath := fs.String("feeds", "./feeds.json", "path to JSON feeds list")
	platform := fs.String("os", "", "target platform filter (windows/linux/macos/android)")
	cacheDir := fs.String("cache", defaultCache, "directory for ETag/TTL feed cache")
	concurrency := fs.Int("concurrency", 6, "max concurrent requests")
	timeout := fs.Duration("timeout", 25*time.Second, "search timeout")
	checkTimeout := fs.Duration("check-timeout", 15*time.Second, "independent timeout budget for -check link probing")
	limit := fs.Int("limit", 30, "max displayed results (0 = unlimited)")
	checkLinks := fs.Bool("check", false, "probe links via HEAD/Range and drop dead URLs")
	asJSON := fs.Bool("json", false, "output structured JSON")
	failOnEmpty := fs.Bool("fail-on-empty", false, "exit non-zero when 0 items are returned")
	noBreaker := fs.Bool("no-breaker", false, "bypass per-source failure cooldown circuit breaker")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")
	allowEnvRaw := fs.String("allow-env", "", "comma-separated scoped env vars allowed in rule headers (ruleID:VAR)")

	pos, setFlags, err := parseFlexibleFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 || *checkTimeout <= 0 || *concurrency < 1 || *limit < 0 {
		fmt.Fprintln(stderr, "error: invalid numeric/duration flag values")
		return 2
	}
	allowedEnv, err := parseAllowEnv(*allowEnvRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	query := strings.TrimSpace(strings.Join(pos, " "))
	if query == "" {
		fmt.Fprintln(stderr, "error: search query is required")
		return 2
	}

	rules, err := engine.LoadRulesDir(*rulesDir, setFlags["rules"])
	if err != nil {
		fmt.Fprintf(stderr, "load rules failed: %v\n", err)
		return 1
	}
	feeds, err := engine.LoadFeedsFile(*feedsPath, setFlags["feeds"])
	if err != nil {
		fmt.Fprintf(stderr, "load feeds failed: %v\n", err)
		return 1
	}
	if len(rules) == 0 && len(feeds) == 0 {
		fmt.Fprintln(stderr, "error: no rules or feeds loaded")
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	eng := engine.NewEngineWithOptions(engine.Options{
		AllowPrivateIP: *allowPrivate,
		DisableBreaker: *noBreaker,
		AllowedEnv:     allowedEnv,
	})
	defer eng.Close()

	report := eng.RunSearch(sigCtx, engine.SearchRequest{
		Rules:         rules,
		Feeds:         feeds,
		CacheDir:      *cacheDir,
		Query:         engine.SearchQuery{Query: query, Platform: *platform},
		Concurrency:   *concurrency,
		Limit:         *limit,
		CheckLinks:    *checkLinks,
		SearchTimeout: *timeout,
		CheckTimeout:  *checkTimeout,
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		renderTable(report, stdout, stderr)
	}

	if len(report.Items) == 0 && (len(report.Errors) > 0 || *failOnEmpty) {
		return 1
	}
	return 0
}

func renderTable(report engine.SearchReport, stdout, stderr io.Writer) {
	if len(report.Items) == 0 {
		fmt.Fprintln(stdout, "No results found.")
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "TITLE\tVERSION\tSIZE\tDATE\tSOURCES\tURL")
		for _, it := range report.Items {
			ver := fallbackDash(it.Version)
			size := fallbackDash(formatBytes(it.SizeBytes, it.SizeRaw))
			dateStr := "-"
			if it.PublishedAt != nil && !it.PublishedAt.IsZero() {
				dateStr = it.PublishedAt.Format("2006-01-02")
			}
			link := it.PageURL
			if link == "" && len(it.URIs) > 0 {
				link = it.URIs[0]
			}
			title := it.Title
			if it.Stale {
				title += " [stale]"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				truncate(sanitizeCell(title), 42),
				truncate(sanitizeCell(ver), 14),
				sanitizeCell(size),
				dateStr,
				sanitizeCell(strings.Join(it.Sources, ",")),
				sanitizeCell(link),
			)
		}
		_ = tw.Flush()
	}

	if report.DroppedDead > 0 {
		fmt.Fprintf(stderr, "\nFiltered %d dead item(s) via -check.\n", report.DroppedDead)
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintln(stderr, "\nSource warnings:")
		for _, sw := range report.Warnings {
			fmt.Fprintf(stderr, "  [%s] %s\n", sw.SourceID, sw.Err)
		}
	}
	if len(report.Errors) > 0 {
		fmt.Fprintln(stderr, "\nSource errors:")
		for _, se := range report.Errors {
			fmt.Fprintf(stderr, "  [%s] %s\n", se.SourceID, se.Err)
		}
	}
}

func sanitizeCell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncate(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

func formatBytes(n int64, raw string) string {
	if n <= 0 {
		return raw
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runGet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output file path (default: inferred from URL)")
	sha := fs.String("sha256", "", "expected 64-char hex SHA-256 checksum")
	timeout := fs.Duration("timeout", 5*time.Minute, "download timeout")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")

	pos, _, err := parseFlexibleFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 || len(pos) == 0 {
		fmt.Fprintln(stderr, "usage: pkgdex get [-o file] [-sha256 hex] [-timeout 5m] <url...>")
		return 2
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, *timeout)
	defer cancel()

	eng := engine.NewEngineWithOptions(engine.Options{AllowPrivateIP: *allowPrivate})
	defer eng.Close()

	res, err := eng.Download(ctx, pos, *outPath, *sha, nil)
	if err != nil {
		fmt.Fprintf(stderr, "download failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Saved: %s (%s)\nSHA256: %s\nSource: %s\n",
		res.OutputPath, formatBytes(res.Bytes, "0 B"), res.SHA256, res.URL)
	return 0
}

func runSync(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	srcURL := fs.String("url", "", "URL of a YAML rule or JSON rule manifest")
	rulesDir := fs.String("rules", "./rules", "destination directory for validated rules")
	timeout := fs.Duration("timeout", 30*time.Second, "sync timeout")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")

	if _, _, err := parseFlexibleFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*srcURL) == "" || *timeout <= 0 {
		fmt.Fprintln(stderr, "usage: pkgdex sync -url <rule_or_manifest_url> [-rules ./rules]")
		return 2
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, *timeout)
	defer cancel()

	eng := engine.NewEngineWithOptions(engine.Options{AllowPrivateIP: *allowPrivate})
	defer eng.Close()

	res, err := eng.SyncRules(ctx, *srcURL, *rulesDir)
	if err != nil {
		fmt.Fprintf(stderr, "sync failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Synced %d rule(s) into %s:\n", len(res.Saved), *rulesDir)
	for _, s := range res.Saved {
		fmt.Fprintf(stdout, "  + %s\n", s)
	}
	for _, sk := range res.Skipped {
		fmt.Fprintf(stderr, "  ! skipped %s\n", sk)
	}
	return 0
}
