package engine

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	stdhtml "html"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	xmlTagStripRe = regexp.MustCompile(`<[^>]+>`)
	bareVersionRe = regexp.MustCompile(`(?i)^v?\d+\.\d+(?:\.\d+){0,2}(?:-[0-9a-z.-]+)?$`)
)

func isXMLPrefix(b []byte) bool {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	return len(trimmed) > 0 && trimmed[0] == '<'
}

func validateXMLStream(f *os.File, size int64) error {
	if size < 7 {
		return errors.New("xml feed payload is empty or truncated")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReader(f)
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}

	dec := xml.NewDecoder(br)
	dec.Strict = true
	dec.Entity = xml.HTMLEntity
	var rootName string
	depth := 0
	rootClosed := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("xml feed is corrupt or truncated: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if rootClosed {
				return errors.New("xml feed contains multiple root elements")
			}
			depth++
			if rootName == "" {
				rootName = strings.ToLower(el.Name.Local)
				if rootName != "rss" && rootName != "feed" {
					return fmt.Errorf("unsupported xml root <%s> (expected <rss> or <feed>)", el.Name.Local)
				}
			}
		case xml.EndElement:
			depth--
			if depth == 0 && rootName != "" {
				rootClosed = true
			}
		}
	}
	if rootName == "" {
		return errors.New("xml feed contains no root element")
	}
	if depth != 0 {
		return errors.New("xml feed is truncated (unclosed elements)")
	}
	return nil
}

type rssEnclosure struct {
	URL    string `xml:"url,attr"`
	Length string `xml:"length,attr"`
}

type rssItemXML struct {
	Title       string         `xml:"title"`
	Link        string         `xml:"link"`
	Description string         `xml:"description"`
	PubDate     string         `xml:"pubDate"`
	Categories  []string       `xml:"category"`
	Enclosures  []rssEnclosure `xml:"enclosure"`
}

type atomLinkXML struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

type atomCategoryXML struct {
	Term  string `xml:"term,attr"`
	Label string `xml:"label,attr"`
}

type atomEntryXML struct {
	Title      string            `xml:"title"`
	Links      []atomLinkXML     `xml:"link"`
	Summary    string            `xml:"summary"`
	Content    string            `xml:"content"`
	Updated    string            `xml:"updated"`
	Published  string            `xml:"published"`
	Categories []atomCategoryXML `xml:"category"`
}

// StreamSearchXMLFeed streams and filters RSS 2.0 (<rss>) and Atom 1.0 (<feed>) release feeds.
func StreamSearchXMLFeed(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	dec.Entity = xml.HTMLEntity

	queryTokens := strings.Fields(strings.ToLower(q.Query))
	wantPlatform := normalizePlatformName(q.Platform)
	now := time.Now().UTC()

	var (
		feedTitle  string
		rootName   string
		depth      int
		rootClosed bool
		inHeader   = true
		results    []Item
	)

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode xml feed: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if rootClosed {
				return nil, errors.New("xml feed contains multiple root elements")
			}
			local := strings.ToLower(el.Name.Local)
			if rootName == "" {
				rootName = local
				if rootName != "rss" && rootName != "feed" {
					return nil, fmt.Errorf("unsupported xml root <%s> (expected <rss> or <feed>)", el.Name.Local)
				}
			}
			switch local {
			case "title":
				if inHeader && feedTitle == "" {
					var t string
					if err := dec.DecodeElement(&t, &el); err != nil {
						return nil, fmt.Errorf("decode xml feed: %w", err)
					}
					feedTitle = strings.TrimSpace(t)
					continue
				}
				depth++
			case "item":
				inHeader = false
				var entry rssItemXML
				if err := dec.DecodeElement(&entry, &el); err != nil {
					return nil, err
				}
				if it, keep := buildRSSItem(sourceID, feedTitle, entry, queryTokens, wantPlatform, now); keep {
					results = append(results, it)
					if scanCap > 0 && len(results) >= scanCap {
						return results, nil
					}
				}
				continue
			case "entry":
				inHeader = false
				var entry atomEntryXML
				if err := dec.DecodeElement(&entry, &el); err != nil {
					return nil, err
				}
				if it, keep := buildAtomItem(sourceID, feedTitle, entry, queryTokens, wantPlatform, now); keep {
					results = append(results, it)
					if scanCap > 0 && len(results) >= scanCap {
						return results, nil
					}
				}
				continue
			default:
				depth++
			}
		case xml.EndElement:
			depth--
			if depth < 0 {
				return nil, errors.New("xml feed has unexpected closing tag")
			}
			if depth == 0 && rootName != "" {
				rootClosed = true
			}
		}
	}
	if rootName == "" {
		return nil, errors.New("xml feed contains no root element")
	}
	if depth != 0 {
		return nil, errors.New("xml feed is truncated (unclosed elements)")
	}
	return results, nil
}

func stripXMLSummary(raw string) string {
	s := xmlTagStripRe.ReplaceAllString(raw, " ")
	s = stdhtml.UnescapeString(s)
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > 240 {
		return string(runes[:239]) + "…"
	}
	return s
}

func buildRSSItem(sourceID, feedTitle string, entry rssItemXML, tokens []string, wantPlatform string, now time.Time) (Item, bool) {
	title := formatFeedEntryTitle(stdhtml.UnescapeString(entry.Title), feedTitle)
	if title == "" {
		return Item{}, false
	}
	searchTags := append([]string{feedTitle}, entry.Categories...)
	if !matchesQuery(title, searchTags, tokens) {
		return Item{}, false
	}
	platforms := inferPlatformsFromText(title)
	if !matchesPlatform(platforms, wantPlatform) {
		return Item{}, false
	}

	var uris []string
	var sizeBytes int64
	for _, enc := range entry.Enclosures {
		if u := strings.TrimSpace(enc.URL); isHTTPURL(u) {
			uris = appendUnique(uris, u)
		}
		if sizeBytes == 0 && enc.Length != "" {
			sizeBytes = ParseSizeBytes(enc.Length)
		}
	}
	var pubPtr *time.Time
	if t, ok := ParseDate(entry.PubDate, "", now); ok {
		pubPtr = &t
	}
	pageURL := strings.TrimSpace(entry.Link)
	if !isHTTPURL(pageURL) {
		pageURL = ""
	}
	sid := firstNonEmpty(sourceID, feedTitle)
	return Item{
		SourceID:    sid,
		Title:       title,
		Description: stripXMLSummary(entry.Description),
		Platforms:   platforms,
		SizeBytes:   sizeBytes,
		PublishedAt: pubPtr,
		PageURL:     pageURL,
		URIs:        uris,
		Tags:        entry.Categories,
	}, true
}

func buildAtomItem(sourceID, feedTitle string, entry atomEntryXML, tokens []string, wantPlatform string, now time.Time) (Item, bool) {
	title := formatFeedEntryTitle(stdhtml.UnescapeString(entry.Title), feedTitle)
	if title == "" {
		return Item{}, false
	}
	var tags []string
	for _, c := range entry.Categories {
		if v := firstNonEmpty(c.Label, c.Term); v != "" {
			tags = append(tags, v)
		}
	}
	searchTags := append([]string{feedTitle}, tags...)
	if !matchesQuery(title, searchTags, tokens) {
		return Item{}, false
	}
	platforms := inferPlatformsFromText(title)
	if !matchesPlatform(platforms, wantPlatform) {
		return Item{}, false
	}

	var pageURL string
	var uris []string
	for _, l := range entry.Links {
		href := strings.TrimSpace(l.Href)
		if !isHTTPURL(href) {
			continue
		}
		rel := strings.ToLower(strings.TrimSpace(l.Rel))
		if rel == "enclosure" {
			uris = appendUnique(uris, href)
		} else if pageURL == "" && (rel == "" || rel == "alternate") {
			pageURL = href
		}
	}
	var pubPtr *time.Time
	if t, ok := ParseDate(firstNonEmpty(entry.Updated, entry.Published), "", now); ok {
		pubPtr = &t
	}
	sid := firstNonEmpty(sourceID, feedTitle)
	return Item{
		SourceID:    sid,
		Title:       title,
		Description: stripXMLSummary(firstNonEmpty(entry.Summary, entry.Content)),
		Platforms:   platforms,
		PublishedAt: pubPtr,
		PageURL:     pageURL,
		URIs:        uris,
		Tags:        tags,
	}, true
}

func inferPlatformsFromText(s string) []string {
	low := strings.ToLower(s)
	var out []string
	if strings.Contains(low, "windows") || strings.Contains(low, "win64") || strings.Contains(low, ".exe") || strings.Contains(low, ".msi") {
		out = append(out, "windows")
	}
	if strings.Contains(low, "android") || strings.Contains(low, ".apk") {
		out = append(out, "android")
	}
	if strings.Contains(low, "linux") || strings.Contains(low, ".appimage") || strings.Contains(low, ".deb") {
		out = append(out, "linux")
	}
	if strings.Contains(low, "macos") || strings.Contains(low, "darwin") || strings.Contains(low, ".dmg") {
		out = append(out, "macos")
	}
	return out
}

func formatFeedEntryTitle(rawTitle, feedTitle string) string {
	title := strings.TrimSpace(rawTitle)
	if title == "" {
		return ""
	}
	ft := strings.TrimSpace(feedTitle)
	if ft != "" && bareVersionRe.MatchString(title) {
		ft = strings.TrimPrefix(ft, "Release notes from ")
		return strings.TrimSpace(ft) + " " + title
	}
	return title
}
