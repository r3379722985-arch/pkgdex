package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andybalholm/cascadia"
	"golang.org/x/net/html"
)

func ParseResponse(r io.Reader, baseURL *url.URL, rule *CompiledRule) ([]Item, error) {
	items, _, err := ParseResponseWithWarnings(r, baseURL, rule)
	return items, err
}

func ParseResponseWithWarnings(r io.Reader, baseURL *url.URL, rule *CompiledRule) ([]Item, []string, error) {
	fctx := FilterContext{BaseURL: baseURL, Now: time.Now().UTC()}
	switch rule.Raw.Search.ResponseType {
	case "html":
		items, err := parseHTML(r, rule, fctx)
		return items, nil, err
	case "json":
		return parseJSON(r, rule, fctx)
	default:
		return nil, nil, fmt.Errorf("unsupported response_type: %q", rule.Raw.Search.ResponseType)
	}
}

// ---------------- HTML Parser ----------------

func parseHTML(r io.Reader, rule *CompiledRule, fctx FilterContext) ([]Item, error) {
	doc, err := html.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("parse html: %w", err)
	}

	rows := cascadia.QueryAll(doc, rule.RowSelector)
	if rule.Raw.Rows.Limit > 0 && len(rows) > rule.Raw.Rows.Limit {
		rows = rows[:rule.Raw.Rows.Limit]
	}

	items := make([]Item, 0, len(rows))
	for _, row := range rows {
		rawFields := make(map[string][]string, len(rule.Fields))
		skipRow := false

		for _, name := range rule.FieldOrder {
			cf := rule.Fields[name]
			var nodes []*html.Node
			if cf.Selector == nil {
				nodes = []*html.Node{row}
			} else if cf.Spec.Multiple {
				nodes = cascadia.QueryAll(row, cf.Selector)
			} else if n := cascadia.Query(row, cf.Selector); n != nil {
				nodes = []*html.Node{n}
			}

			var values []string
			for _, n := range nodes {
				var rawVal string
				if cf.Spec.Attribute != "" {
					rawVal = extractNodeAttr(n, cf.Spec.Attribute)
				} else {
					rawVal = extractNodeText(n, cf.RemoveSelector)
				}
				val, err := ApplyCompiledFilters(rawVal, cf.Filters, fctx)
				if err != nil {
					return nil, fmt.Errorf("field %q: %w", name, err)
				}
				if val != "" {
					values = append(values, val)
				}
			}

			if len(values) == 0 && cf.Spec.Default != "" {
				values = []string{cf.Spec.Default}
			}
			if len(values) == 0 && (!cf.Spec.Optional || name == "title") {
				skipRow = true
				break
			}
			if len(values) > 0 {
				rawFields[name] = values
			}
		}

		if skipRow {
			continue
		}
		if item, ok := buildItem(rule.Raw.ID, rawFields, fctx.Now); ok {
			items = append(items, item)
		}
	}
	return items, nil
}

func extractNodeAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func extractNodeText(root *html.Node, removeSel cascadia.Matcher) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.ElementNode {
			switch strings.ToLower(cur.Data) {
			case "script", "style", "noscript", "svg", "template":
				return
			case "br":
				b.WriteByte(' ')
				return
			}
			if cur != root && removeSel != nil && removeSel.Match(cur) {
				return
			}
			if isSepTag(cur.Data) {
				b.WriteByte(' ')
			}
		}
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if cur.Type == html.ElementNode && isSepTag(cur.Data) {
			b.WriteByte(' ')
		}
	}
	walk(root)
	return strings.Join(strings.Fields(b.String()), " ")
}

func isSepTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "div", "p", "li", "tr", "td", "th", "span", "a", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article":
		return true
	default:
		return false
	}
}

// ---------------- JSON API Parser ----------------

func skipUTF8BOM(r io.Reader) *bufio.Reader {
	br := bufio.NewReader(r)
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	return br
}

func parseJSON(r io.Reader, rule *CompiledRule, fctx FilterContext) ([]Item, []string, error) {
	dec := json.NewDecoder(skipUTF8BOM(r))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, nil, fmt.Errorf("decode json: %w", err)
	}

	arr, err := resolveJSONRows(root, rule.Raw.Rows.Path)
	if err != nil {
		return nil, nil, err
	}
	if len(arr) == 0 {
		return nil, nil, nil
	}
	if rule.Raw.Rows.Limit > 0 && len(arr) > rule.Raw.Rows.Limit {
		arr = arr[:rule.Raw.Rows.Limit]
	}

	var ignoredFields map[string]int
	items := make([]Item, 0, len(arr))
	for _, row := range arr {
		rawFields := make(map[string][]string, len(rule.Fields))
		skipRow := false

		for _, name := range rule.FieldOrder {
			cf := rule.Fields[name]
			var filtered []string
			if cf.Spec.Path != "" {
				fieldIgnored := false
				for _, valNode := range lookupJSONPathAll(row, cf.Spec.Path) {
					vals, ignored := stringifyJSONValueTrack(valNode)
					if ignored {
						fieldIgnored = true
					}
					for _, rv := range vals {
						out, err := ApplyCompiledFilters(rv, cf.Filters, fctx)
						if err != nil {
							return nil, nil, fmt.Errorf("field %q: %w", name, err)
						}
						if out != "" {
							filtered = append(filtered, out)
						}
					}
				}
				if fieldIgnored {
					if ignoredFields == nil {
						ignoredFields = make(map[string]int)
					}
					ignoredFields[name]++
				}
			}

			if len(filtered) == 0 && cf.Spec.Default != "" {
				filtered = []string{cf.Spec.Default}
			}
			if len(filtered) == 0 && (!cf.Spec.Optional || name == "title") {
				skipRow = true
				break
			}
			if len(filtered) > 0 {
				rawFields[name] = filtered
			}
		}

		if skipRow {
			continue
		}
		if item, ok := buildItem(rule.Raw.ID, rawFields, fctx.Now); ok {
			items = append(items, item)
		}
	}
	return items, buildNestedFieldWarnings(ignoredFields, "row"), nil
}

// resolveJSONRows resolves rows.path into a flat slice of row elements.
// Supports root arrays, single nested arrays, and wildcard paths like "groups.*.items" or "items.*".
func resolveJSONRows(root any, path string) ([]any, error) {
	if path == "" {
		arr, ok := root.([]any)
		if !ok {
			return nil, fmt.Errorf("rows.path %q does not resolve to array", path)
		}
		return arr, nil
	}

	nodes := lookupJSONPathAll(root, path)
	if len(nodes) == 0 {
		return nil, nil
	}

	hasWildcard := strings.Contains(path, "*")
	var rows []any
	sawArray := false
	sawObject := false
	for _, n := range nodes {
		switch v := n.(type) {
		case []any:
			sawArray = true
			rows = append(rows, v...)
		case map[string]any:
			if !hasWildcard {
				return nil, fmt.Errorf("rows.path %q does not resolve to array", path)
			}
			sawObject = true
			rows = append(rows, v)
		default:
			if !hasWildcard {
				return nil, fmt.Errorf("rows.path %q does not resolve to array", path)
			}
			return nil, fmt.Errorf("rows.path %q wildcard matched unsupported non-container node (%T)", path, n)
		}
	}
	if sawArray && sawObject {
		return nil, fmt.Errorf("rows.path %q wildcard matched mixed array and object nodes", path)
	}
	return rows, nil
}

func lookupJSONPathAll(node any, path string) []any {
	if node == nil {
		return nil
	}
	if path == "" {
		return []any{node}
	}

	current := []any{node}
	for _, seg := range strings.Split(path, ".") {
		var next []any
		for _, cur := range current {
			if seg == "*" {
				if arr, ok := cur.([]any); ok {
					for _, elem := range arr {
						if elem != nil {
							next = append(next, elem)
						}
					}
				}
				continue
			}

			switch v := cur.(type) {
			case map[string]any:
				if child, ok := v[seg]; ok && child != nil {
					next = append(next, child)
				}
			case []any:
				idx, err := strconv.Atoi(seg)
				if err == nil && idx >= 0 && idx < len(v) && v[idx] != nil {
					next = append(next, v[idx])
				}
			}
		}
		if len(next) == 0 {
			return nil
		}
		current = next
	}
	return current
}

func stringifyJSONValue(v any) []string {
	vals, _ := stringifyJSONValueTrack(v)
	return vals
}

func stringifyJSONValueTrack(v any) ([]string, bool) {
	switch val := v.(type) {
	case string:
		return []string{val}, false
	case json.Number:
		return []string{val.String()}, false
	case bool:
		return []string{strconv.FormatBool(val)}, false
	case []any:
		out := make([]string, 0, len(val))
		ignored := false
		for _, elem := range val {
			sub, subIgnored := stringifyJSONValueTrack(elem)
			if subIgnored {
				ignored = true
			}
			out = append(out, sub...)
		}
		return out, ignored
	case map[string]any:
		return nil, true
	default:
		return nil, false
	}
}

func buildNestedFieldWarnings(counts map[string]int, unit string) []string {
	if len(counts) == 0 {
		return nil
	}
	fields := make([]string, 0, len(counts))
	for f := range counts {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	warns := make([]string, 0, len(fields))
	for _, f := range fields {
		warns = append(warns, fmt.Sprintf("field %q ignored nested object/array value in %d %s(s)", f, counts[f], unit))
	}
	return warns
}

// ---------------- Flexible Feed JSON Types ----------------

type flexString struct {
	val     string
	ignored bool
}

func (f *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		f.val = ""
		f.ignored = false
		return nil
	}
	if b[0] == '{' || b[0] == '[' {
		f.val = ""
		f.ignored = true
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		f.val = s
		f.ignored = false
		return nil
	}
	f.val = string(b)
	f.ignored = false
	return nil
}

type flexStrings struct {
	vals    []string
	ignored bool
}

func (f *flexStrings) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		f.vals = nil
		f.ignored = false
		return nil
	}
	if b[0] == '[' {
		var raw []flexString
		if err := json.Unmarshal(b, &raw); err != nil {
			return err
		}
		out := make([]string, 0, len(raw))
		ignored := false
		for _, s := range raw {
			if s.ignored {
				ignored = true
			}
			if v := strings.TrimSpace(s.val); v != "" {
				out = append(out, v)
			}
		}
		f.vals = out
		f.ignored = ignored
		return nil
	}
	var single flexString
	if err := json.Unmarshal(b, &single); err != nil {
		return err
	}
	f.ignored = single.ignored
	if v := strings.TrimSpace(single.val); v != "" {
		f.vals = []string{v}
	} else {
		f.vals = nil
	}
	return nil
}

// ---------------- Streaming Static Feed Scanner (Constant Memory) ----------------

var errScanCapReached = errors.New("scan cap reached")

// StreamSearchFeed streams and filters static JSON feeds:
// - Root object with "items" (schema=1) or "downloads" (Hydra format)
// - Root JSON array of FeedItem / HydraDownload entries
func StreamSearchFeed(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, error) {
	items, _, err := StreamSearchFeedWithWarnings(r, sourceID, q, scanCap)
	return items, err
}

// StreamSearchFeedWithWarnings streams and filters static JSON feeds while collecting non-fatal schema warnings
// (such as nested objects/arrays encountered in scalar/list fields).
func StreamSearchFeedWithWarnings(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, []string, error) {
	dec := json.NewDecoder(skipUTF8BOM(r))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, fmt.Errorf("read feed root: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return nil, nil, fmt.Errorf("feed root must be a json object or array")
	}

	queryTokens := strings.Fields(strings.ToLower(q.Query))
	wantPlatform := normalizePlatformName(q.Platform)
	now := time.Now().UTC()

	var feedName string
	var results []Item
	var ignoredFields map[string]int

	recordIgnored := func(field string, ignored bool) {
		if !ignored {
			return
		}
		if ignoredFields == nil {
			ignoredFields = make(map[string]int)
		}
		ignoredFields[field]++
	}

	decodeFeedItem := func() error {
		if scanCap > 0 && len(results) >= scanCap {
			return errScanCapReached
		}
		var raw struct {
			Title         flexString  `json:"title"`
			Version       flexString  `json:"version"`
			Platform      flexStrings `json:"platform"`
			Arch          flexStrings `json:"arch"`
			Size          flexString  `json:"size"`
			FileSize      flexString  `json:"fileSize"`
			UploadDate    flexString  `json:"upload_date"`
			UploadDateAlt flexString  `json:"uploadDate"`
			PageURL       flexString  `json:"page_url"`
			URIs          flexStrings `json:"uris"`
			SHA256        flexString  `json:"sha256"`
			Tags          flexStrings `json:"tags"`
		}
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		recordIgnored("title", raw.Title.ignored)
		recordIgnored("version", raw.Version.ignored)
		recordIgnored("platform", raw.Platform.ignored)
		recordIgnored("arch", raw.Arch.ignored)
		recordIgnored("size", raw.Size.ignored)
		recordIgnored("fileSize", raw.FileSize.ignored)
		recordIgnored("upload_date", raw.UploadDate.ignored)
		recordIgnored("uploadDate", raw.UploadDateAlt.ignored)
		recordIgnored("page_url", raw.PageURL.ignored)
		recordIgnored("uris", raw.URIs.ignored)
		recordIgnored("sha256", raw.SHA256.ignored)
		recordIgnored("tags", raw.Tags.ignored)

		title := strings.TrimSpace(raw.Title.val)
		if title == "" {
			return nil
		}
		if !matchesQuery(title, raw.Tags.vals, queryTokens) {
			return nil
		}
		platforms := normalizePlatformSlice(raw.Platform.vals)
		if !matchesPlatform(platforms, wantPlatform) {
			return nil
		}
		sizeRaw := strings.TrimSpace(raw.Size.val)
		if sizeRaw == "" {
			sizeRaw = strings.TrimSpace(raw.FileSize.val)
		}
		dateRaw := strings.TrimSpace(raw.UploadDate.val)
		if dateRaw == "" {
			dateRaw = strings.TrimSpace(raw.UploadDateAlt.val)
		}
		var pubPtr *time.Time
		if t, ok := ParseDate(dateRaw, "", now); ok {
			pubPtr = &t
		}
		results = append(results, Item{
			SourceID:    sourceID,
			Title:       title,
			Version:     strings.TrimSpace(raw.Version.val),
			Platforms:   platforms,
			Arch:        normalizeLowerSlice(raw.Arch.vals),
			SizeRaw:     sizeRaw,
			SizeBytes:   ParseSizeBytes(sizeRaw),
			PublishedAt: pubPtr,
			PageURL:     strings.TrimSpace(raw.PageURL.val),
			URIs:        raw.URIs.vals,
			SHA256:      strings.ToLower(strings.TrimSpace(raw.SHA256.val)),
			Tags:        raw.Tags.vals,
		})
		if scanCap > 0 && len(results) >= scanCap {
			return errScanCapReached
		}
		return nil
	}

	if delim == '[' {
		capped := false
		for dec.More() {
			if err := decodeFeedItem(); err != nil {
				if errors.Is(err, errScanCapReached) {
					capped = true
					break
				}
				return nil, nil, err
			}
		}
		if !capped {
			if err := verifyJSONStreamEnd(dec, ']'); err != nil {
				return nil, nil, err
			}
		}
		return results, buildNestedFieldWarnings(ignoredFields, "item"), nil
	}

	capped := false
objLoop:
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			continue
		}

		switch key {
		case "name":
			if err := dec.Decode(&feedName); err != nil {
				return nil, nil, err
			}
		case "items", "downloads":
			if err := streamArray(dec, decodeFeedItem); err != nil {
				if errors.Is(err, errScanCapReached) {
					capped = true
					break objLoop
				}
				return nil, nil, err
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, nil, err
			}
		}
	}
	if !capped {
		if err := verifyJSONStreamEnd(dec, '}'); err != nil {
			return nil, nil, err
		}
	}

	if sourceID == "" && feedName != "" {
		for i := range results {
			results[i].SourceID = feedName
		}
	}
	return results, buildNestedFieldWarnings(ignoredFields, "item"), nil
}

func verifyJSONStreamEnd(dec *json.Decoder, closeDelim json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("feed payload is truncated JSON (unclosed container)")
		}
		return fmt.Errorf("feed payload is corrupt or truncated JSON: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != closeDelim {
		return fmt.Errorf("feed payload expected closing %q, got %v", closeDelim, tok)
	}
	if extra, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("feed payload has trailing corrupt data: %w", err)
		}
		return fmt.Errorf("feed payload contains unexpected trailing JSON token %v", extra)
	}
	return nil
}

func streamArray(dec *json.Decoder, onElem func() error) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return fmt.Errorf("expected json array")
	}
	for dec.More() {
		if err := onElem(); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	if errors.Is(err, io.EOF) {
		return errors.New("feed payload is truncated JSON (unclosed container)")
	}
	return err
}

func matchesQuery(title string, tags []string, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	hay := strings.ToLower(title + " " + strings.Join(tags, " "))
	for _, tk := range tokens {
		if !strings.Contains(hay, tk) {
			return false
		}
	}
	return true
}

func normalizePlatformName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "win", "win32", "win64", "windows":
		return "windows"
	case "mac", "osx", "darwin", "macos":
		return "macos"
	case "linux", "gnu/linux":
		return "linux"
	case "android", "apk":
		return "android"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizePlatformSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		v := normalizePlatformName(s)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func matchesPlatform(platforms []string, want string) bool {
	want = normalizePlatformName(want)
	if want == "" || len(platforms) == 0 {
		return true
	}
	for _, p := range platforms {
		if normalizePlatformName(p) == want {
			return true
		}
	}
	return false
}

// ---------------- Normalization ----------------

func buildItem(sourceID string, fields map[string][]string, now time.Time) (Item, bool) {
	first := func(k string) string {
		if v := fields[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	title := first("title")
	if title == "" {
		return Item{}, false
	}

	var pubPtr *time.Time
	if t, ok := ParseDate(first("date"), "", now); ok {
		pubPtr = &t
	}
	item := Item{
		SourceID:    sourceID,
		Title:       title,
		Description: first("description"),
		Version:     first("version"),
		Platforms:   normalizePlatformSlice(fields["platform"]),
		Arch:        normalizeLowerSlice(fields["arch"]),
		SizeRaw:     first("size"),
		SizeBytes:   ParseSizeBytes(first("size")),
		PublishedAt: pubPtr,
		PageURL:     first("page_url"),
		SHA256:      strings.ToLower(first("sha256")),
		Tags:        fields["tags"],
	}
	if u := fields["download_url"]; len(u) > 0 {
		item.URIs = append(item.URIs, u...)
	}
	if u := fields["uris"]; len(u) > 0 {
		item.URIs = append(item.URIs, u...)
	}
	if s := first("score"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			item.Score = n
		}
	}

	known := map[string]struct{}{
		"title": {}, "description": {}, "version": {}, "platform": {}, "arch": {},
		"size": {}, "date": {}, "page_url": {}, "download_url": {}, "uris": {},
		"sha256": {}, "tags": {}, "score": {},
	}
	for k, v := range fields {
		if _, ok := known[k]; !ok && len(v) > 0 {
			if item.Extra == nil {
				item.Extra = make(map[string]string)
			}
			item.Extra[k] = strings.Join(v, ", ")
		}
	}
	return item, true
}

func normalizeLowerSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		v := strings.ToLower(strings.TrimSpace(s))
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}
