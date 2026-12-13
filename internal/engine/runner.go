package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/html/charset"
)

const (
	maxRuleBodyBytes  = 8 << 20
	maxRedirects      = 5
	defaultMaxRetries = 2
	maxRetryBackoff   = 30 * time.Second
)

var (
	ErrSSRFBlocked   = errors.New("ssrf guard")
	envPlaceholderRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	nonEnvCharRe     = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

type sensitiveHeadersCtxKey struct{}

type Options struct {
	AllowPrivateIP bool                                  // Allow loopback/private IPs (for local testing or trusted LAN mirrors)
	AllowedEnv     []string                              // Extra env vars strictly scoped as "ruleID:VAR"
	Proxy          func(*http.Request) (*url.URL, error) // Optional proxy selector; defaults to http.ProxyFromEnvironment
}

type Engine struct {
	Client       *http.Client
	limiter      *rateLimiter
	feedLocks    sync.Map // map[string]*sync.Mutex
	scopedEnv    map[string]map[string]struct{}
	initWarnings []string
}

type fetchResult struct {
	Body        []byte
	FinalURL    *url.URL
	ContentType string
	StatusCode  int
	Warnings    []string
}

type httpStatusError struct {
	StatusCode int
	RetryAfter time.Duration
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("http status %d", e.StatusCode)
}

func (e *httpStatusError) retryable() bool {
	switch e.StatusCode {
	case http.StatusRequestTimeout,
		http.StatusTooEarly,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func NewEngine() *Engine {
	return NewEngineWithOptions(Options{})
}

func NewEngineWithOptions(opts Options) *Engine {
	directDialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !opts.AllowPrivateIP {
		directDialer.ControlContext = ssrfControlContext
	}

	directTransport := &http.Transport{
		DialContext:         directDialer.DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}

	proxyDialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	proxyFn := opts.Proxy
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	proxyTransport := &http.Transport{
		Proxy:               proxyFn,
		DialContext:         proxyDialer.DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}

	scoped := make(map[string]map[string]struct{})
	var initWarns []string
	for _, entry := range opts.AllowedEnv {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		ruleID, varName, ok := strings.Cut(e, ":")
		r := strings.TrimSpace(ruleID)
		v := strings.TrimSpace(varName)
		if !ok || r == "" || v == "" {
			initWarns = append(initWarns, fmt.Sprintf("ignored invalid AllowedEnv entry %q (expected ruleID:VAR)", e))
			continue
		}
		if scoped[r] == nil {
			scoped[r] = make(map[string]struct{})
		}
		scoped[r][v] = struct{}{}
	}

	var rt http.RoundTripper = &proxyAwareSafeTransport{
		direct:         directTransport,
		proxied:        proxyTransport,
		proxyFunc:      proxyFn,
		allowPrivateIP: opts.AllowPrivateIP,
	}

	return &Engine{
		Client: &http.Client{
			Transport: rt,
			Timeout:   0,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxRedirects {
					return fmt.Errorf("stopped after %d redirects", maxRedirects)
				}
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("blocked redirect to scheme %q", req.URL.Scheme)
				}
				// Strip rule env-expanded headers on cross-host/cross-port redirects or HTTPS->HTTP downgrades.
				if len(via) > 0 {
					crossOrigin := !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) ||
						effectivePort(req.URL) != effectivePort(via[0].URL)
					downgrade := strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")
					if crossOrigin || downgrade {
						if hdrs, ok := req.Context().Value(sensitiveHeadersCtxKey{}).([]string); ok {
							for _, h := range hdrs {
								req.Header.Del(h)
							}
						}
					}
				}
				return nil
			},
		},
		limiter:      newRateLimiter(),
		scopedEnv:    scoped,
		initWarnings: initWarns,
	}
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func (e *Engine) Close() {
	if e == nil || e.Client == nil {
		return
	}
	if t, ok := e.Client.Transport.(*proxyAwareSafeTransport); ok {
		t.direct.CloseIdleConnections()
		t.proxied.CloseIdleConnections()
		return
	}
	e.Client.CloseIdleConnections()
}

type proxyAwareSafeTransport struct {
	direct         *http.Transport
	proxied        *http.Transport
	proxyFunc      func(*http.Request) (*url.URL, error)
	allowPrivateIP bool
}

func (t *proxyAwareSafeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	proxyURL, err := t.proxyFunc(req)
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		return t.direct.RoundTrip(req)
	}
	if !t.allowPrivateIP {
		if err := validateProxyTargetHost(req.Context(), req.URL.Hostname()); err != nil {
			return nil, err
		}
	}
	return t.proxied.RoundTrip(req)
}

func validateProxyTargetHost(ctx context.Context, host string) error {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return fmt.Errorf("%w: empty target host", ErrSSRFBlocked)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return fmt.Errorf("%w: blocked local target host %q", ErrSSRFBlocked, host)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if isBlockedIP(ip.Unmap()) {
			return fmt.Errorf("%w: blocked non-public target ip %s", ErrSSRFBlocked, ip)
		}
		return nil
	}
	if isAmbiguousNumericHost(h) {
		return fmt.Errorf("%w: blocked non-canonical numeric host %q", ErrSSRFBlocked, host)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", h)
	if err != nil {
		return fmt.Errorf("%w: dns verification failed for %q: %w", ErrSSRFBlocked, host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: dns returned no addresses for %q", ErrSSRFBlocked, host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip.Unmap()) {
			return fmt.Errorf("%w: host %q resolved to non-public ip %s", ErrSSRFBlocked, host, ip.Unmap())
		}
	}
	return nil
}

func isAmbiguousNumericHost(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 0, 64); err != nil {
			return false
		}
	}
	return true
}

func (e *Engine) Execute(ctx context.Context, rule *CompiledRule, q SearchQuery) ([]Item, error) {
	items, _, err := e.ExecuteWithWarnings(ctx, rule, q)
	return items, err
}

// InitWarnings returns non-fatal configuration warnings collected when constructing the Engine.
func (e *Engine) InitWarnings() []string {
	if len(e.initWarnings) == 0 {
		return nil
	}
	return append([]string(nil), e.initWarnings...)
}

func (e *Engine) ExecuteWithWarnings(ctx context.Context, rule *CompiledRule, q SearchQuery) ([]Item, []string, error) {
	res, err := e.fetchWithFallback(ctx, rule, q)
	if err != nil {
		return nil, nil, err
	}
	items, parseWarns, err := ParseResponseWithWarnings(bytes.NewReader(res.Body), res.FinalURL, rule)
	warns := res.Warnings
	if len(parseWarns) > 0 {
		warns = append(append([]string(nil), warns...), parseWarns...)
	}
	return items, warns, err
}

func (e *Engine) fetchWithFallback(ctx context.Context, rule *CompiledRule, q SearchQuery) (*fetchResult, error) {
	timeout := rule.Raw.RateLimit.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	maxRetries := defaultMaxRetries
	if rule.Raw.RateLimit.MaxRetries != nil {
		maxRetries = *rule.Raw.RateLimit.MaxRetries
	}

	var lastErr error
	for _, base := range rule.Raw.Links {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for attempt := 0; attempt <= maxRetries; attempt++ {
			if err := e.limiter.Wait(ctx, rule.Raw.ID, rule.Raw.RateLimit.Delay); err != nil {
				return nil, err
			}

			reqCtx, cancel := context.WithTimeout(ctx, timeout)
			res, err := e.fetchOnce(reqCtx, rule, base, q)
			cancel()
			if err == nil {
				if rule.Raw.Search.ResponseType == "html" {
					decoded, decErr := decodeHTMLToUTF8(res.Body, res.ContentType)
					if decErr != nil {
						return nil, fmt.Errorf("mirror %s: %w", base, decErr)
					}
					res.Body = decoded
				}
				return res, nil
			}

			lastErr = fmt.Errorf("mirror %s: %w", base, err)
			if ctx.Err() != nil {
				return nil, lastErr
			}
			if errors.Is(err, ErrSSRFBlocked) {
				break
			}

			var stErr *httpStatusError
			if errors.As(err, &stErr) {
				if !stErr.retryable() || attempt == maxRetries {
					break
				}
				if err := sleepWithContext(ctx, calcBackoff(stErr.RetryAfter, attempt)); err != nil {
					return nil, err
				}
				continue
			}

			if attempt == maxRetries {
				break
			}
			if err := sleepWithContext(ctx, calcBackoff(0, attempt)); err != nil {
				return nil, err
			}
		}
	}
	return nil, lastErr
}

func (e *Engine) fetchOnce(ctx context.Context, rule *CompiledRule, base string, q SearchQuery) (*fetchResult, error) {
	pathReplacer := strings.NewReplacer(
		"{{.Query}}", url.PathEscape(q.Query),
		"{{.Platform}}", url.PathEscape(q.Platform),
	)
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	relURL, err := url.Parse(pathReplacer.Replace(rule.Raw.Search.Path))
	if err != nil {
		return nil, err
	}
	u := baseURL.ResolveReference(relURL)

	valReplacer := strings.NewReplacer(
		"{{.Query}}", q.Query,
		"{{.Platform}}", q.Platform,
	)

	var body io.Reader
	var contentType string

	switch rule.Method {
	case http.MethodGet:
		query := u.Query()
		for k, tpl := range rule.Raw.Search.Params {
			val := valReplacer.Replace(tpl)
			if val == "" && strings.Contains(tpl, "{{.") {
				continue
			}
			query.Set(k, val)
		}
		u.RawQuery = query.Encode()

	case http.MethodPost:
		if rule.BodyType == "json" {
			payload := make(map[string]string, len(rule.Raw.Search.Params))
			for k, tpl := range rule.Raw.Search.Params {
				val := valReplacer.Replace(tpl)
				if val == "" && strings.Contains(tpl, "{{.") {
					continue
				}
				payload[k] = val
			}
			b, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			body = bytes.NewReader(b)
			contentType = "application/json"
		} else {
			form := url.Values{}
			for k, tpl := range rule.Raw.Search.Params {
				val := valReplacer.Replace(tpl)
				if val == "" && strings.Contains(tpl, "{{.") {
					continue
				}
				form.Set(k, val)
			}
			body = strings.NewReader(form.Encode())
			contentType = "application/x-www-form-urlencoded"
		}
	}

	var warnings []string
	var sensitiveHeaders []string
	headersToSet := make(map[string]string, len(rule.Raw.Headers))
	for k, v := range rule.Raw.Headers {
		if strings.EqualFold(k, "Accept-Encoding") || strings.EqualFold(k, "Host") {
			continue
		}
		expanded, ok, usedEnv, warn := e.expandEnvHeader(rule.Raw.ID, k, v)
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if ok {
			headersToSet[k] = expanded
			if usedEnv {
				sensitiveHeaders = append(sensitiveHeaders, k)
			}
		}
	}

	reqCtx := ctx
	if len(sensitiveHeaders) > 0 {
		reqCtx = context.WithValue(ctx, sensitiveHeadersCtxKey{}, sensitiveHeaders)
	}
	req, err := http.NewRequestWithContext(reqCtx, rule.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", UserAgent())
	for k, v := range headersToSet {
		req.Header.Set(k, v)
	}

	resp, err := e.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &httpStatusError{
			StatusCode: resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleBodyBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes limit", maxRuleBodyBytes)
	}

	finalBase := resp.Request.URL
	if finalBase == nil {
		finalBase = baseURL
	}
	return &fetchResult{
		Body:        data,
		FinalURL:    finalBase,
		ContentType: resp.Header.Get("Content-Type"),
		StatusCode:  resp.StatusCode,
		Warnings:    warnings,
	}, nil
}

func decodeHTMLToUTF8(raw []byte, contentType string) ([]byte, error) {
	r, err := charset.NewReader(bytes.NewReader(raw), contentType)
	if err != nil {
		return raw, nil
	}
	limit := maxRuleBodyBytes * 2
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return raw, nil
	}
	if len(out) > limit {
		return nil, fmt.Errorf("html page too large after charset decoding (exceeds %d bytes UTF-8 limit)", limit)
	}
	if len(out) == 0 {
		return raw, nil
	}
	return out, nil
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func calcBackoff(retryAfter time.Duration, attempt int) time.Duration {
	d := retryAfter
	if d <= 0 {
		d = time.Duration(1<<attempt) * 800 * time.Millisecond
	}
	if d > maxRetryBackoff {
		return maxRetryBackoff
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func ruleEnvPrefix(ruleID string) string {
	clean := strings.Trim(nonEnvCharRe.ReplaceAllString(strings.ToUpper(ruleID), "_"), "_")
	if clean == "" {
		return ""
	}
	return "PKGDEX_" + clean + "_"
}

// isEnvAllowed restricts env expansion to the rule's own PKGDEX_<RULE_ID>_* namespace
// or explicit per-rule grants via Options.AllowedEnv ("ruleID:VAR").
func (e *Engine) isEnvAllowed(ruleID, key string) bool {
	if prefix := ruleEnvPrefix(ruleID); prefix != "" && strings.HasPrefix(key, prefix) {
		return true
	}
	if m := e.scopedEnv[ruleID]; m != nil {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func (e *Engine) expandEnvHeader(ruleID, headerName, raw string) (string, bool, bool, string) {
	var blockedKey, missingKey string
	usedEnv := false
	res := envPlaceholderRe.ReplaceAllStringFunc(raw, func(match string) string {
		usedEnv = true
		key := match[2 : len(match)-1]
		if !e.isEnvAllowed(ruleID, key) {
			if blockedKey == "" {
				blockedKey = key
			}
			return ""
		}
		val, ok := os.LookupEnv(key)
		if !ok || val == "" {
			if missingKey == "" {
				missingKey = key
			}
			return ""
		}
		return val
	})
	if blockedKey != "" {
		return "", false, false, fmt.Sprintf("header %q skipped: env %q not allowed for rule %q (use %s* or -allow-env %s:%s)", headerName, blockedKey, ruleID, ruleEnvPrefix(ruleID), ruleID, blockedKey)
	}
	if missingKey != "" {
		return "", false, false, fmt.Sprintf("header %q skipped: env %q is not set", headerName, missingKey)
	}
	return res, true, usedEnv, ""
}

func ssrfControlContext(_ context.Context, _, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid peer addr %q: %w", ErrSSRFBlocked, address, err)
	}
	ip := ap.Addr().Unmap()
	if isBlockedIP(ip) {
		return fmt.Errorf("%w: blocked non-public ip %s", ErrSSRFBlocked, ip)
	}
	return nil
}

// isBlockedIP rejects loopback, RFC1918 private, link-local (cloud metadata), CGNAT, multicast, and unspecified IPs.
// 198.18.0.0/15 is intentionally not blocked so Fake-IP TUN proxies remain functional.
func isBlockedIP(ip netip.Addr) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

type rateLimiter struct {
	mu    sync.Mutex
	gates map[string]*ruleGate
}

type ruleGate struct {
	mu          sync.Mutex
	nextAllowed time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{gates: make(map[string]*ruleGate)}
}

func (l *rateLimiter) getGate(id string) *ruleGate {
	l.mu.Lock()
	defer l.mu.Unlock()
	g, ok := l.gates[id]
	if !ok {
		g = &ruleGate{}
		l.gates[id] = g
	}
	return g
}

func (l *rateLimiter) Wait(ctx context.Context, ruleID string, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	g := l.getGate(ruleID)
	g.mu.Lock()
	now := time.Now()
	slot := g.nextAllowed
	if now.After(slot) {
		slot = now
	}
	g.nextAllowed = slot.Add(delay)
	g.mu.Unlock()

	return sleepWithContext(ctx, time.Until(slot))
}
