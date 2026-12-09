package engine

import (
	"fmt"
	stdhtml "html"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxRelativeDateUnits = 100000

type FilterContext struct {
	BaseURL *url.URL
	Now     time.Time
}

// CompiledFilter holds validated arguments and pre-compiled RE2 regexes.
type CompiledFilter struct {
	Name string
	Args []string
	Re   *regexp.Regexp
}

var (
	commonDateLayouts = []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02",
		"2006-1-2",
		"2006/01/02 15:04:05",
		"2006/01/02",
		"2006/1/2",
		time.RFC1123,
		time.RFC1123Z,
		"Jan 2, 2006",
		"02 Jan 2006",
	}

	relativeCNRe = regexp.MustCompile(`^(\d+)\s*(秒|分钟|分|小时|天|日|周|星期|个月|月|年)前$`)
	relativeENRe = regexp.MustCompile(`^(\d+)\s*(sec(?:ond)?s?|min(?:ute)?s?|hours?|hrs?|days?|weeks?|months?|years?)\s+ago$`)
	digitsOnlyRe = regexp.MustCompile(`^\d+$`)
)

func CompileFilter(spec FilterSpec) (CompiledFilter, error) {
	cf := CompiledFilter{Name: spec.Name, Args: spec.Args}
	switch spec.Name {
	case "trim", "lower", "abs_url", "date", "html_unescape":
		return cf, nil
	case "trim_prefix", "trim_suffix":
		if len(spec.Args) < 1 {
			return CompiledFilter{}, fmt.Errorf("filter %s requires 1 arg", spec.Name)
		}
		return cf, nil
	case "replace":
		if len(spec.Args) < 2 {
			return CompiledFilter{}, fmt.Errorf("filter replace requires 2 args")
		}
		return cf, nil
	case "regex":
		if len(spec.Args) < 1 {
			return CompiledFilter{}, fmt.Errorf("filter regex requires 1 pattern arg")
		}
		re, err := regexp.Compile(spec.Args[0])
		if err != nil {
			return CompiledFilter{}, fmt.Errorf("invalid regex %q: %w", spec.Args[0], err)
		}
		cf.Re = re
		return cf, nil
	default:
		return CompiledFilter{}, fmt.Errorf("unknown filter: %q", spec.Name)
	}
}

func ApplyCompiledFilters(val string, filters []CompiledFilter, fctx FilterContext) (string, error) {
	cur := val
	now := fctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	for _, f := range filters {
		switch f.Name {
		case "trim":
			if len(f.Args) > 0 {
				cur = strings.Trim(cur, f.Args[0])
			} else {
				cur = strings.TrimSpace(cur)
			}
		case "trim_prefix":
			cur = strings.TrimPrefix(cur, f.Args[0])
		case "trim_suffix":
			cur = strings.TrimSuffix(cur, f.Args[0])
		case "lower":
			cur = strings.ToLower(cur)
		case "replace":
			cur = strings.ReplaceAll(cur, f.Args[0], f.Args[1])
		case "html_unescape":
			cur = stdhtml.UnescapeString(cur)
		case "regex":
			matches := f.Re.FindStringSubmatch(cur)
			if len(matches) == 0 {
				cur = ""
			} else if len(matches) > 1 {
				cur = matches[1]
			} else {
				cur = matches[0]
			}
		case "abs_url":
			cur = resolveSafeURL(cur, fctx.BaseURL)
		case "date":
			layout := ""
			if len(f.Args) > 0 {
				layout = f.Args[0]
			}
			if t, ok := ParseDate(cur, layout, now); ok {
				cur = t.UTC().Format(time.RFC3339)
			}
		}
	}
	return cur, nil
}

// resolveSafeURL resolves relative URLs against base, keeping http/https (with host) and magnet.
// Malformed or disallowed URLs return "" instead of aborting the entire page parse.
func resolveSafeURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if strings.EqualFold(u.Scheme, "magnet") {
		return raw
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.String()
}

// ParseDate parses custom layouts, ISO/RFC timestamps, Unix sec/ms, and CN/EN relative dates.
func ParseDate(raw, customLayout string, now time.Time) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if customLayout != "" {
		if t, err := time.Parse(customLayout, s); err == nil {
			return t.UTC(), true
		}
	}
	for _, layout := range commonDateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}

	if digitsOnlyRe.MatchString(s) {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			switch len(s) {
			case 10:
				return time.Unix(n, 0).UTC(), true
			case 13:
				return time.UnixMilli(n).UTC(), true
			}
		}
	}

	switch s {
	case "刚刚", "今天":
		return now.UTC(), true
	case "昨天":
		return now.AddDate(0, 0, -1).UTC(), true
	case "前天":
		return now.AddDate(0, 0, -2).UTC(), true
	}
	if m := relativeCNRe.FindStringSubmatch(s); len(m) == 3 {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 0 || n > maxRelativeDateUnits {
			return time.Time{}, false
		}
		switch m[2] {
		case "秒":
			return now.Add(-time.Duration(n) * time.Second).UTC(), true
		case "分", "分钟":
			return now.Add(-time.Duration(n) * time.Minute).UTC(), true
		case "小时":
			return now.Add(-time.Duration(n) * time.Hour).UTC(), true
		case "天", "日":
			return now.AddDate(0, 0, -n).UTC(), true
		case "周", "星期":
			return now.AddDate(0, 0, -n*7).UTC(), true
		case "月", "个月":
			return now.AddDate(0, -n, 0).UTC(), true
		case "年":
			if n > 1000 {
				return time.Time{}, false
			}
			return now.AddDate(-n, 0, 0).UTC(), true
		}
	}

	low := strings.ToLower(s)
	switch low {
	case "just now", "now", "today":
		return now.UTC(), true
	case "yesterday":
		return now.AddDate(0, 0, -1).UTC(), true
	}
	if m := relativeENRe.FindStringSubmatch(low); len(m) == 3 {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 0 || n > maxRelativeDateUnits {
			return time.Time{}, false
		}
		u := m[2]
		switch {
		case strings.HasPrefix(u, "sec"):
			return now.Add(-time.Duration(n) * time.Second).UTC(), true
		case strings.HasPrefix(u, "min"):
			return now.Add(-time.Duration(n) * time.Minute).UTC(), true
		case strings.HasPrefix(u, "h"):
			return now.Add(-time.Duration(n) * time.Hour).UTC(), true
		case strings.HasPrefix(u, "day"):
			return now.AddDate(0, 0, -n).UTC(), true
		case strings.HasPrefix(u, "week"):
			return now.AddDate(0, 0, -n*7).UTC(), true
		case strings.HasPrefix(u, "month"):
			return now.AddDate(0, -n, 0).UTC(), true
		case strings.HasPrefix(u, "year"):
			if n > 1000 {
				return time.Time{}, false
			}
			return now.AddDate(-n, 0, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// ParseSizeBytes parses strings like "1,234.5 KiB", "1.58 MB", or "512 Bytes" into bytes.
func ParseSizeBytes(raw string) int64 {
	s := strings.ReplaceAll(raw, "\u00a0", " ")
	s = strings.ReplaceAll(s, ",", "")
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0
	}

	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0
	}
	num, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || num < 0 || math.IsNaN(num) || math.IsInf(num, 0) {
		return 0
	}

	unit := strings.TrimSpace(s[i:])
	var mult float64
	switch unit {
	case "", "B", "BYTE", "BYTES":
		mult = 1
	case "K", "KB", "KIB":
		mult = 1024
	case "M", "MB", "MIB":
		mult = 1024 * 1024
	case "G", "GB", "GIB":
		mult = 1024 * 1024 * 1024
	case "T", "TB", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return 0
	}
	val := math.Round(num * mult)
	if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || val >= float64(math.MaxInt64) {
		return 0
	}
	return int64(val)
}
