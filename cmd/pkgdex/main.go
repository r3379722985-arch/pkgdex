package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"pkgdex/internal/engine"
	"pkgdex/internal/ui"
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
	case "ui":
		return runUI(args[1:], false, stdout, stderr)
	case "serve":
		return runUI(args[1:], true, stdout, stderr)
	case "search":
		return runSearch(args[1:], stdout, stderr)
	case "watch":
		return runWatch(args[1:], stdout, stderr)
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
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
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
  pkgdex ui [flags]                    Launch Liquid Glass desktop web UI (auto-opens browser)
  pkgdex serve [flags]                 Run embedded web UI server headlessly (LAN/NAS/daemon)
  pkgdex search [flags] [--] <query>   Search across YAML rules, JSON/F-Droid & RSS/Atom feeds
  pkgdex watch <add|list|check|mark|rm> Track software versions and check for new releases
  pkgdex get [flags] <url...>          Multi-part download with mirror failover & SHA-256 verify
  pkgdex sync [flags]                  Download & validate YAML rules or a rule manifest
  pkgdex mcp [flags]                   Run stdio MCP (JSON-RPC 2.0) server for AI agents
  pkgdex debug [flags] [--] <query>    Trace rule extraction & filters step-by-step
  pkgdex validate [flags]              Validate YAML rules and/or JSON feeds
  pkgdex doctor [flags]                Diagnose rules, feeds, watchlist, breaker & dirs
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
	outPath := fs.String("o", "", "output file path or destination directory")
	sha := fs.String("sha256", "", "expected 64-char hex SHA-256 checksum")
	checksumURL := fs.String("checksum-url", "", "optional URL to SHA256SUMS / .sha256 manifest")
	conns := fs.Int("j", 4, "parallel HTTP Range connections (1 disables chunking)")
	timeout := fs.Duration("timeout", 5*time.Minute, "download timeout")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")

	pos, _, err := parseFlexibleFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 || *conns < 1 || len(pos) == 0 {
		fmt.Fprintln(stderr, "usage: pkgdex get [-o file] [-j 4] [-sha256 hex] [-checksum-url url] [-timeout 5m] <url...>")
		return 2
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, *timeout)
	defer cancel()

	eng := engine.NewEngineWithOptions(engine.Options{AllowPrivateIP: *allowPrivate})
	defer eng.Close()

	expectedSHA := strings.TrimSpace(*sha)
	if expectedSHA == "" && strings.TrimSpace(*checksumURL) != "" {
		resolvedOut := engine.ResolveDownloadOutPath(*outPath, pos[0])
		resolved, cerr := eng.ResolveChecksum(
			ctx,
			strings.TrimSpace(*checksumURL),
			filepath.Base(resolvedOut),
			engine.InferDownloadFilename(pos[0]),
		)
		if cerr != nil {
			fmt.Fprintf(stderr, "resolve checksum failed: %v\n", cerr)
			return 1
		}
		expectedSHA = resolved
	}

	res, err := eng.DownloadWithOptions(ctx, pos, *outPath, engine.DownloadOptions{
		Connections:    *conns,
		ExpectedSHA256: expectedSHA,
	})
	if err != nil {
		fmt.Fprintf(stderr, "download failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Saved: %s (%s, %dx)\nSHA256: %s\nSource: %s\n",
		res.OutputPath, formatBytes(res.Bytes, "0 B"), res.Chunks, res.SHA256, res.URL)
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

func runUI(args []string, headless bool, stdout, stderr io.Writer) int {
	defaultCache := filepath.Join(os.TempDir(), "pkgdex-cache")

	cmdName := "ui"
	if headless {
		cmdName = "serve"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8787", "listen address (e.g. 127.0.0.1:8787 or 0.0.0.0:8787)")
	rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
	feedsPath := fs.String("feeds", "./feeds.json", "path to JSON feeds list")
	watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
	downloadDir := fs.String("downloads", "./downloads", "destination directory for downloads")
	cacheDir := fs.String("cache", defaultCache, "directory for feed & breaker cache")
	noOpen := fs.Bool("no-open", headless, "do not automatically open the browser")
	noBreaker := fs.Bool("no-breaker", false, "disable per-source failure cooldown")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")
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

	srv, err := ui.NewServer(ui.Config{
		RulesDir:       *rulesDir,
		FeedsPath:      *feedsPath,
		WatchlistPath:  *watchPath,
		CacheDir:       *cacheDir,
		DownloadDir:    *downloadDir,
		AllowPrivateIP: *allowPrivate,
		DisableBreaker: *noBreaker,
		AllowedEnv:     allowedEnv,
	})
	if err != nil {
		fmt.Fprintf(stderr, "init ui failed: %v\n", err)
		return 1
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen %s failed: %v\n", *addr, err)
		return 1
	}

	displayURL := "http://" + ln.Addr().String()
	if strings.HasPrefix(ln.Addr().String(), "[::]:") || strings.HasPrefix(ln.Addr().String(), "0.0.0.0:") {
		if _, port, perr := net.SplitHostPort(ln.Addr().String()); perr == nil {
			displayURL = "http://127.0.0.1:" + port
		}
	}
	fmt.Fprintf(stdout, "pkgdex %s UI running at %s (Press Ctrl+C to stop)\n", engine.Version, displayURL)

	if !*noOpen {
		go openBrowser(displayURL)
	}

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-sigCtx.Done():
		srv.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func openBrowser(rawURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	_ = cmd.Start()
}

func runWatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, `Usage:
  pkgdex watch add [flags] <name>      Add a package to watchlist
  pkgdex watch list [flags]            List tracked packages
  pkgdex watch check [flags]           Check all tracked packages for new releases
  pkgdex watch mark [flags] <id> [ver] Mark package as updated to latest/specified version
  pkgdex watch rm [flags] <id>         Remove a package from watchlist`)
		if len(args) == 0 {
			return 2
		}
		return 0
	}

	defaultCache := filepath.Join(os.TempDir(), "pkgdex-cache")
	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "add":
		fs := flag.NewFlagSet("watch add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
		query := fs.String("query", "", "custom search query (defaults to name)")
		ver := fs.String("version", "", "currently installed version")
		platform := fs.String("os", "", "target platform filter")
		sourceID := fs.String("source", "", "optional pin to a specific source ID")
		pos, _, err := parseFlexibleFlags(fs, subArgs)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		name := strings.TrimSpace(strings.Join(pos, " "))
		if name == "" {
			fmt.Fprintln(stderr, "error: package name is required")
			return 2
		}
		q := strings.TrimSpace(*query)
		if q == "" {
			q = name
		}
		list, err := engine.LoadWatchlist(*watchPath)
		if err != nil {
			fmt.Fprintf(stderr, "load watchlist failed: %v\n", err)
			return 1
		}
		entry := engine.WatchEntry{
			ID:             engine.NormalizeWatchID(name),
			Name:           name,
			Query:          q,
			Platform:       strings.TrimSpace(*platform),
			SourceID:       strings.TrimSpace(*sourceID),
			CurrentVersion: strings.TrimSpace(*ver),
			Status:         engine.WatchStatusUnchecked,
		}
		replaced := false
		for i := range list {
			if strings.EqualFold(list[i].ID, entry.ID) {
				list[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, entry)
		}
		if err := engine.SaveWatchlist(*watchPath, list); err != nil {
			fmt.Fprintf(stderr, "save watchlist failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Watching %s (id=%s, query=%q)\n", entry.Name, entry.ID, entry.Query)
		return 0

	case "list":
		fs := flag.NewFlagSet("watch list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
		asJSON := fs.Bool("json", false, "output JSON")
		if _, _, err := parseFlexibleFlags(fs, subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		list, err := engine.LoadWatchlist(*watchPath)
		if err != nil {
			fmt.Fprintf(stderr, "load watchlist failed: %v\n", err)
			return 1
		}
		renderWatchlist(list, *asJSON, stdout)
		return 0

	case "rm", "remove":
		fs := flag.NewFlagSet("watch rm", flag.ContinueOnError)
		fs.SetOutput(stderr)
		watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
		pos, _, err := parseFlexibleFlags(fs, subArgs)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if len(pos) == 0 {
			fmt.Fprintln(stderr, "error: watch entry id is required")
			return 2
		}
		list, err := engine.LoadWatchlist(*watchPath)
		if err != nil {
			fmt.Fprintf(stderr, "load watchlist failed: %v\n", err)
			return 1
		}
		target := strings.TrimSpace(pos[0])
		next := make([]engine.WatchEntry, 0, len(list))
		removed := false
		for _, it := range list {
			if strings.EqualFold(it.ID, target) {
				removed = true
				continue
			}
			next = append(next, it)
		}
		if !removed {
			fmt.Fprintf(stderr, "watch entry %q not found\n", target)
			return 1
		}
		if err := engine.SaveWatchlist(*watchPath, next); err != nil {
			fmt.Fprintf(stderr, "save watchlist failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Removed %s from watchlist.\n", target)
		return 0

	case "mark":
		fs := flag.NewFlagSet("watch mark", flag.ContinueOnError)
		fs.SetOutput(stderr)
		watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
		pos, _, err := parseFlexibleFlags(fs, subArgs)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if len(pos) == 0 {
			fmt.Fprintln(stderr, "usage: pkgdex watch mark <id> [version]")
			return 2
		}
		list, err := engine.LoadWatchlist(*watchPath)
		if err != nil {
			fmt.Fprintf(stderr, "load watchlist failed: %v\n", err)
			return 1
		}
		found := false
		for i := range list {
			if strings.EqualFold(list[i].ID, strings.TrimSpace(pos[0])) {
				ver := list[i].LatestVersion
				if len(pos) > 1 {
					ver = strings.TrimSpace(pos[1])
				}
				list[i].CurrentVersion = ver
				list[i].Status = engine.WatchStatusUpToDate
				found = true
				break
			}
		}
		if !found {
			fmt.Fprintf(stderr, "watch entry %q not found\n", pos[0])
			return 1
		}
		if err := engine.SaveWatchlist(*watchPath, list); err != nil {
			fmt.Fprintf(stderr, "save watchlist failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Marked %s as up-to-date.\n", pos[0])
		return 0

	case "check":
		fs := flag.NewFlagSet("watch check", flag.ContinueOnError)
		fs.SetOutput(stderr)
		watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
		rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
		feedsPath := fs.String("feeds", "./feeds.json", "path to JSON feeds list")
		cacheDir := fs.String("cache", defaultCache, "cache directory")
		timeout := fs.Duration("timeout", 45*time.Second, "check timeout")
		asJSON := fs.Bool("json", false, "output JSON")
		noBreaker := fs.Bool("no-breaker", false, "disable per-source failure cooldown")
		allowPrivate := fs.Bool("allow-private", false, "allow private/loopback target IPs")
		allowEnvRaw := fs.String("allow-env", "", "comma-separated scoped env vars (ruleID:VAR)")
		_, setFlags, err := parseFlexibleFlags(fs, subArgs)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if *timeout <= 0 {
			fmt.Fprintln(stderr, "error: -timeout must be positive")
			return 2
		}
		allowedEnv, aerr := parseAllowEnv(*allowEnvRaw)
		if aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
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
		list, err := engine.LoadWatchlist(*watchPath)
		if err != nil {
			fmt.Fprintf(stderr, "load watchlist failed: %v\n", err)
			return 1
		}
		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(sigCtx, *timeout)
		defer cancel()

		eng := engine.NewEngineWithOptions(engine.Options{
			AllowPrivateIP: *allowPrivate,
			DisableBreaker: *noBreaker,
			AllowedEnv:     allowedEnv,
		})
		defer eng.Close()

		checked := eng.CheckWatchlist(ctx, rules, feeds, *cacheDir, list, 4)
		if err := engine.SaveWatchlist(*watchPath, checked); err != nil {
			fmt.Fprintf(stderr, "save watchlist failed: %v\n", err)
			return 1
		}
		renderWatchlist(checked, *asJSON, stdout)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown watch subcommand: %s\n", sub)
		return 2
	}
}

func renderWatchlist(list []engine.WatchEntry, asJSON bool, stdout io.Writer) {
	if list == nil {
		list = []engine.WatchEntry{}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "Watchlist is empty.")
		return
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tCURRENT\tLATEST\tSTATUS\tURL")
	for _, e := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeCell(e.ID),
			truncate(sanitizeCell(e.Name), 28),
			fallbackDash(e.CurrentVersion),
			fallbackDash(e.LatestVersion),
			fallbackDash(e.Status),
			sanitizeCell(e.LatestURL),
		)
	}
	_ = tw.Flush()
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	defaultCache := filepath.Join(os.TempDir(), "pkgdex-cache")

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "./rules", "directory containing YAML rules")
	feedsPath := fs.String("feeds", "./feeds.json", "path to JSON feeds list")
	watchPath := fs.String("watchlist", "./watchlist.json", "path to watchlist file")
	cacheDir := fs.String("cache", defaultCache, "directory for feed & breaker cache")

	if _, _, err := parseFlexibleFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	issues := 0
	fmt.Fprintf(stdout, "pkgdex %s (%s/%s)\n", engine.Version, runtime.GOOS, runtime.GOARCH)

	// 1. Rules
	rules, rerr := engine.LoadRulesDir(*rulesDir, false)
	if rerr != nil {
		fmt.Fprintf(stdout, "[FAIL] rules (%s): %v\n", *rulesDir, rerr)
		issues++
	} else {
		detailCnt := 0
		for _, r := range rules {
			if r.Detail != nil {
				detailCnt++
			}
		}
		fmt.Fprintf(stdout, "[OK]   rules (%s): %d valid (%d two-stage)\n", *rulesDir, len(rules), detailCnt)
	}

	// 2. Feeds
	feeds, ferr := engine.LoadFeedsFile(*feedsPath, false)
	if ferr != nil {
		fmt.Fprintf(stdout, "[FAIL] feeds (%s): %v\n", *feedsPath, ferr)
		issues++
	} else {
		fmt.Fprintf(stdout, "[OK]   feeds (%s): %d configured\n", *feedsPath, len(feeds))
	}

	// 3. Watchlist
	watch, werr := engine.LoadWatchlist(*watchPath)
	if werr != nil {
		fmt.Fprintf(stdout, "[FAIL] watchlist (%s): %v\n", *watchPath, werr)
		issues++
	} else {
		updates := 0
		for _, w := range watch {
			if w.Status == engine.WatchStatusUpdateAvailable {
				updates++
			}
		}
		fmt.Fprintf(stdout, "[OK]   watchlist (%s): %d tracked (%d updates available)\n", *watchPath, len(watch), updates)
	}

	// 4. Circuit Breaker
	cb := engine.LoadCircuitBreaker(*cacheDir)
	snap := cb.Snapshot(time.Now())
	openCnt := 0
	for _, s := range snap {
		if s.Open {
			openCnt++
		}
	}
	fmt.Fprintf(stdout, "[OK]   breaker (%s): %d tracked (%d open)\n", *cacheDir, len(snap), openCnt)

	if issues > 0 {
		fmt.Fprintf(stderr, "doctor found %d issue(s).\n", issues)
		return 1
	}
	return 0
}
