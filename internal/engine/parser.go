package engine

import (
	"bufio"
	"bytes"
	"compress/gzip"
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

var knownItemFields = map[string]struct{}{
	"title": {}, "description": {}, "version": {}, "platform": {}, "arch": {},
	"size": {}, "date": {}, "page_url": {}, "detail_url": {}, "download_url": {}, "uris": {},
	"sha256": {}, "tags": {}, "score": {},
}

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

// ParseDetailResponse parses a single second-stage detail page/object into raw field values.
func ParseDetailResponse(r io.Reader, baseURL *url.URL, detail *CompiledDetail) (map[string][]string, error) {
	fctx := FilterContext{BaseURL: baseURL, Now: time.Now().UTC()}
	switch detail.ResponseType {
	case "html":
		doc, err := html.Parse(r)
		if err != nil {
			return nil, fmt.Errorf("parse detail html: %w", err)
		}
		fields, _, err := extractHTMLFields(doc, detail.FieldOrder, detail.Fields, fctx, false)
		return fields, err
	case "json":
		dec := json.NewDecoder(skipUTF8BOM(r))
		dec.UseNumber()
		var root any
		if err := dec.Decode(&root); err != nil {
			return nil, fmt.Errorf("decode detail json: %w", err)
		}
		fields, _, err := extractJSONFields(root, detail.FieldOrder, detail.Fields, fctx, false, nil)
		return fields, err
	default:
		return nil, fmt.Errorf("unsupported detail response_type: %q", detail.ResponseType)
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
		rawFields, skip, err := extractHTMLFields(row, rule.FieldOrder, rule.Fields, fctx, true)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		if item, ok := buildItem(rule.Raw.ID, rawFields, fctx.Now); ok {
			items = append(items, item)
		}
	}
	return items, nil
}

func extractHTMLFields(
	root *html.Node,
	order []string,
	fields map[string]CompiledField,
	fctx FilterContext,
	enforceRequired bool,
) (map[string][]string, bool, error) {
	out := make(map[string][]string, len(fields))
	for _, name := range order {
		cf := fields[name]
		var values []string
		for _, rawVal := range extractHTMLRawValues(root, cf) {
			val, err := ApplyCompiledFilters(rawVal, cf.Filters, fctx)
			if err != nil {
				return nil, false, fmt.Errorf("field %q: %w", name, err)
			}
			if val != "" {
				values = append(values, val)
			}
		}

		if len(values) == 0 && cf.Spec.Default != "" {
			values = []string{cf.Spec.Default}
		}
		if enforceRequired && len(values) == 0 && (!cf.Spec.Optional || name == "title") {
			return nil, true, nil
		}
		if len(values) > 0 {
			out[name] = values
		}
	}
	return out, false, nil
}

func extractHTMLRawValues(root *html.Node, cf CompiledField) []string {
	var nodes []*html.Node
	if cf.Selector == nil {
		nodes = []*html.Node{root}
	} else if cf.Spec.Multiple {
		nodes = cascadia.QueryAll(root, cf.Selector)
	} else if n := cascadia.Query(root, cf.Selector); n != nil {
		nodes = []*html.Node{n}
	}
	raws := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if cf.Spec.Attribute != "" {
			raws = append(raws, extractNodeAttr(n, cf.Spec.Attribute))
		} else {
			raws = append(raws, extractNodeText(n, cf.RemoveSelector))
		}
	}
	return raws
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
		rawFields, skip, err := extractJSONFields(row, rule.FieldOrder, rule.Fields, fctx, true, &ignoredFields)
		if err != nil {
			return nil, nil, err
		}
		if skip {
			continue
		}
		if item, ok := buildItem(rule.Raw.ID, rawFields, fctx.Now); ok {
			items = append(items, item)
		}
	}
	return items, buildNestedFieldWarnings(ignoredFields, "row"), nil
}

func extractJSONFields(
	row any,
	order []string,
	fields map[string]CompiledField,
	fctx FilterContext,
	enforceRequired bool,
	ignoredFields *map[string]int,
) (map[string][]string, bool, error) {
	out := make(map[string][]string, len(fields))
	for _, name := range order {
		cf := fields[name]
		raws, ignored := extractJSONRawValuesTrack(row, cf.Spec.Path)
		if ignored && ignoredFields != nil {
			if *ignoredFields == nil {
				*ignoredFields = make(map[string]int)
			}
			(*ignoredFields)[name]++
		}
		var filtered []string
		for _, rv := range raws {
			val, err := ApplyCompiledFilters(rv, cf.Filters, fctx)
			if err != nil {
				return nil, false, fmt.Errorf("field %q: %w", name, err)
			}
			if val != "" {
				filtered = append(filtered, val)
			}
		}
		if len(filtered) == 0 && cf.Spec.Default != "" {
			filtered = []string{cf.Spec.Default}
		}
		if enforceRequired && len(filtered) == 0 && (!cf.Spec.Optional || name == "title") {
			return nil, true, nil
		}
		if len(filtered) > 0 {
			out[name] = filtered
		}
	}
	return out, false, nil
}

func extractJSONRawValues(row any, path string) []string {
	raws, _ := extractJSONRawValuesTrack(row, path)
	return raws
}

func extractJSONRawValuesTrack(row any, path string) ([]string, bool) {
	if path == "" {
		return nil, false
	}
	var raws []string
	ignored := false
	for _, valNode := range lookupJSONPathAll(row, path) {
		vals, nodeIgnored := stringifyJSONValueTrack(valNode)
		if nodeIgnored {
			ignored = true
		}
		raws = append(raws, vals...)
	}
	return raws, ignored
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

type limitedErrorReader struct {
	r     io.Reader
	rem   int64
	limit int64
}

func (l *limitedErrorReader) Read(p []byte) (int, error) {
	if l.rem <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("decompressed feed exceeds %d bytes limit", l.limit)
		}
		if err == nil {
			return 0, io.EOF
		}
		return 0, err
	}
	if int64(len(p)) > l.rem {
		p = p[:l.rem]
	}
	n, err := l.r.Read(p)
	l.rem -= int64(n)
	return n, err
}

// openDecodedJSONReader transparently gunzips (with a 128 MiB gzip-bomb cap) and strips an optional UTF-8 BOM.
func openDecodedJSONReader(r io.Reader) (*bufio.Reader, func(), error) {
	br := bufio.NewReader(r)
	cleanup := func() {}
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, cleanup, fmt.Errorf("open gzip feed: %w", err)
		}
		cleanup = func() { _ = gz.Close() }
		br = bufio.NewReader(&limitedErrorReader{
			r:     gz,
			rem:   maxFeedDecompressedBytes,
			limit: maxFeedDecompressedBytes,
		})
	}
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	return br, cleanup, nil
}

// StreamSearchFeed streams and filters static JSON / JSON.GZ feeds:
// - Root object with "items" (schema=1), "downloads" (Hydra), or "packages" (F-Droid index-v2)
// - Root JSON array of FeedItem / HydraDownload entries
func StreamSearchFeed(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, error) {
	items, _, err := StreamSearchFeedWithWarnings(r, sourceID, q, scanCap)
	return items, err
}

// StreamSearchFeedWithWarnings streams and filters static JSON / JSON.GZ feeds while collecting
// non-fatal schema warnings (such as nested objects/arrays encountered in scalar/list fields).
func StreamSearchFeedWithWarnings(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, []string, error) {
	br, cleanup, err := openDecodedJSONReader(r)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	return streamSearchDecodedJSON(br, sourceID, q, scanCap)
}

func streamSearchDecodedJSON(br *bufio.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, []string, error) {
	dec := json.NewDecoder(br)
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
	var repoBaseURL string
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
		if title == "" || !matchesQuery(title, raw.Tags.vals, queryTokens) {
			return nil
		}
		platforms := normalizePlatformSlice(raw.Platform.vals)
		if !matchesPlatform(platforms, wantPlatform) {
			return nil
		}
		sizeRaw := firstNonEmpty(strings.TrimSpace(raw.Size.val), strings.TrimSpace(raw.FileSize.val))
		dateRaw := firstNonEmpty(strings.TrimSpace(raw.UploadDate.val), strings.TrimSpace(raw.UploadDateAlt.val))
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
		case "repo":
			var repo fdroidRepo
			if err := dec.Decode(&repo); err != nil {
				return nil, nil, err
			}
			if repo.Address != "" {
				repoBaseURL = strings.TrimRight(strings.TrimSpace(repo.Address), "/")
			}
			if feedName == "" {
				feedName = pickLocalizedText(repo.Name)
			}
		case "packages":
			if err := streamFDroidPackages(dec, sourceID, queryTokens, wantPlatform, scanCap, &results); err != nil {
				if errors.Is(err, errScanCapReached) {
					capped = true
					break objLoop
				}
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

	// Resolve relative F-Droid APK paths even if "packages" appeared before "repo", and backfill feedName.
	for i := range results {
		if sourceID == "" && feedName != "" {
			results[i].SourceID = feedName
		}
		if repoBaseURL != "" && len(results[i].URIs) > 0 {
			for j, u := range results[i].URIs {
				if strings.HasPrefix(u, "/") {
					results[i].URIs[j] = repoBaseURL + u
				}
			}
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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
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

type fdroidRepo struct {
	Address string            `json:"address"`
	Name    map[string]string `json:"name"`
}

type fdroidMetadata struct {
	Name       map[string]string `json:"name"`
	Summary    map[string]string `json:"summary"`
	Categories []string          `json:"categories"`
	WebSite    string            `json:"webSite"`
}

type fdroidFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type fdroidManifest struct {
	VersionName string `json:"versionName"`
	VersionCode int64  `json:"versionCode"`
}

type fdroidVersion struct {
	Added    int64          `json:"added"`
	File     fdroidFile     `json:"file"`
	Manifest fdroidManifest `json:"manifest"`
}

type fdroidPackage struct {
	Metadata fdroidMetadata           `json:"metadata"`
	Versions map[string]fdroidVersion `json:"versions"`
}

func pickLocalizedText(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range []string{"zh-CN", "zh_CN", "zh", "en-US", "en_US", "en"} {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s := strings.TrimSpace(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func streamFDroidPackages(
	dec *json.Decoder,
	sourceID string,
	queryTokens []string,
	wantPlatform string,
	scanCap int,
	results *[]Item,
) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("expected fdroid packages object")
	}
	for dec.More() {
		pkgKeyTok, err := dec.Token()
		if err != nil {
			return err
		}
		pkgID, _ := pkgKeyTok.(string)

		var pkg fdroidPackage
		if err := dec.Decode(&pkg); err != nil {
			return err
		}
		if wantPlatform != "" && wantPlatform != "android" {
			continue
		}
		title := firstNonEmpty(pickLocalizedText(pkg.Metadata.Name), pkgID)
		summary := pickLocalizedText(pkg.Metadata.Summary)
		searchTags := append([]string{pkgID, summary}, pkg.Metadata.Categories...)
		if !matchesQuery(title, searchTags, queryTokens) {
			continue
		}
		if scanCap > 0 && len(*results) >= scanCap {
			return errScanCapReached
		}

		var (
			bestCode  int64 = -1
			bestAdded int64 = -1
			bestVer   string
			bestFile  string
			bestSHA   string
			bestSize  int64
		)
		for _, ver := range pkg.Versions {
			if ver.Manifest.VersionCode > bestCode || (ver.Manifest.VersionCode == bestCode && ver.Added > bestAdded) {
				bestCode = ver.Manifest.VersionCode
				bestAdded = ver.Added
				bestVer = strings.TrimSpace(ver.Manifest.VersionName)
				bestFile = strings.TrimSpace(ver.File.Name)
				bestSHA = strings.ToLower(strings.TrimSpace(ver.File.SHA256))
				bestSize = ver.File.Size
			}
		}

		var uris []string
		if bestFile != "" {
			if !strings.HasPrefix(bestFile, "/") && !isHTTPURL(bestFile) {
				bestFile = "/" + bestFile
			}
			uris = []string{bestFile}
		}
		var pubPtr *time.Time
		if bestAdded > 0 {
			t := time.UnixMilli(bestAdded).UTC()
			pubPtr = &t
		}
		*results = append(*results, Item{
			SourceID:    sourceID,
			Title:       title,
			Description: summary,
			Version:     bestVer,
			Platforms:   []string{"android"},
			SizeBytes:   bestSize,
			PublishedAt: pubPtr,
			PageURL:     strings.TrimSpace(pkg.Metadata.WebSite),
			URIs:        uris,
			SHA256:      bestSHA,
			Tags:        pkg.Metadata.Categories,
		})
		if scanCap > 0 && len(*results) >= scanCap {
			return errScanCapReached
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

// ---------------- Normalization & Enrichment ----------------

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
	item := Item{
		SourceID:  sourceID,
		Title:     title,
		DetailURL: first("detail_url"),
	}
	if s := first("score"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			item.Score = n
		}
	}
	enrichItem(&item, fields, now)
	return item, true
}

// enrichItem populates empty fields and appends multi-valued fields from extracted key/values.
func enrichItem(it *Item, fields map[string][]string, now time.Time) {
	first := func(k string) string {
		if v := fields[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if it.Description == "" {
		it.Description = first("description")
	}
	if it.Version == "" {
		it.Version = first("version")
	}
	if it.PageURL == "" {
		it.PageURL = first("page_url")
	}
	if it.SHA256 == "" {
		if shas := normalizeLowerSlice(fields["sha256"]); len(shas) == 1 {
			it.SHA256 = shas[0]
		}
	}
	if it.SizeBytes == 0 {
		if sz := first("size"); sz != "" {
			it.SizeRaw = sz
			it.SizeBytes = ParseSizeBytes(sz)
		}
	}
	if it.PublishedAt == nil {
		if t, ok := ParseDate(first("date"), "", now); ok {
			it.PublishedAt = &t
		}
	}
	if p := normalizePlatformSlice(fields["platform"]); len(p) > 0 {
		it.Platforms = appendUnique(it.Platforms, p...)
	}
	if a := normalizeLowerSlice(fields["arch"]); len(a) > 0 {
		it.Arch = appendUnique(it.Arch, a...)
	}
	if u := fields["download_url"]; len(u) > 0 {
		it.URIs = appendUnique(it.URIs, u...)
	}
	if u := fields["uris"]; len(u) > 0 {
		it.URIs = appendUnique(it.URIs, u...)
	}
	if tg := fields["tags"]; len(tg) > 0 {
		it.Tags = appendUnique(it.Tags, tg...)
	}
	for k, v := range fields {
		if _, ok := knownItemFields[k]; !ok && len(v) > 0 {
			if it.Extra == nil {
				it.Extra = make(map[string]string)
			}
			if _, exists := it.Extra[k]; !exists {
				it.Extra[k] = strings.Join(v, ", ")
			}
		}
	}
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
