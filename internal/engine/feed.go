package engine

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxFeedBytes             = 64 << 20
	maxFeedDecompressedBytes = 128 << 20
	defaultFeedCacheTTL      = 6 * time.Hour
	feedSyncTimeout          = 45 * time.Second
)

type feedCacheMeta struct {
	URL          string    `json:"url"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	FetchedAt    time.Time `json:"fetched_at"`
}

// LoadFeedsFile loads and validates feeds.json. When mustExist is true, missing files return an error.
func LoadFeedsFile(path string, mustExist bool) ([]FeedSource, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !mustExist {
			return nil, nil
		}
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	var feeds []FeedSource
	if err := json.Unmarshal(b, &feeds); err != nil {
		return nil, fmt.Errorf("decode feeds %s: %w", path, err)
	}
	for i := range feeds {
		feeds[i].ID = strings.TrimSpace(feeds[i].ID)
		feeds[i].Name = strings.TrimSpace(feeds[i].Name)
		feeds[i].URL = strings.TrimSpace(feeds[i].URL)
		if feeds[i].URL == "" {
			return nil, fmt.Errorf("feeds[%d]: url is required", i)
		}
		if ttlStr := strings.TrimSpace(feeds[i].CacheTTL); ttlStr != "" {
			d, err := time.ParseDuration(ttlStr)
			if err != nil || d < 0 {
				return nil, fmt.Errorf("feeds[%d]: invalid cache_ttl %q", i, feeds[i].CacheTTL)
			}
		}
	}
	return feeds, nil
}

// ValidateCatalog performs an O(1)-memory streaming check of a standalone static catalog
// (.json or .json.gz; schema=1 items, Hydra downloads, F-Droid index-v2 packages, or root array)
// and returns its display name if present.
func ValidateCatalog(catalogPath string) (string, error) {
	f, err := os.Open(catalogPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	br, cleanup, err := openDecodedJSONReader(f)
	if err != nil {
		return "", err
	}
	defer cleanup()

	dec := json.NewDecoder(br)
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("invalid json catalog: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return "", errors.New("catalog root must be a json object or array")
	}
	if delim == '[' {
		if err := skipJSONContainer(dec); err != nil {
			return "", err
		}
		if extra, err := dec.Token(); !errors.Is(err, io.EOF) {
			if err != nil {
				return "", fmt.Errorf("catalog payload has trailing corrupt data: %w", err)
			}
			return "", fmt.Errorf("catalog payload contains unexpected trailing JSON token %v", extra)
		}
		return "", nil
	}

	var feedName string
	foundEntries := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", err
		}
		key, ok := kt.(string)
		if !ok {
			continue
		}
		switch key {
		case "name":
			if err := dec.Decode(&feedName); err != nil {
				return "", err
			}
		case "repo":
			var repo fdroidRepo
			if err := dec.Decode(&repo); err != nil {
				return "", err
			}
			if feedName == "" {
				feedName = pickLocalizedText(repo.Name)
			}
		case "items", "downloads":
			arrTok, err := dec.Token()
			if err != nil {
				return "", err
			}
			if d, ok := arrTok.(json.Delim); !ok || d != '[' {
				return "", fmt.Errorf("catalog field %q must be an array", key)
			}
			if err := skipJSONContainer(dec); err != nil {
				return "", err
			}
			foundEntries = true
		case "packages":
			objTok, err := dec.Token()
			if err != nil {
				return "", err
			}
			if d, ok := objTok.(json.Delim); !ok || d != '{' {
				return "", errors.New("fdroid catalog field packages must be an object")
			}
			if err := skipJSONContainer(dec); err != nil {
				return "", err
			}
			foundEntries = true
		default:
			if err := skipJSONValue(dec); err != nil {
				return "", err
			}
		}
	}
	if err := verifyJSONStreamEnd(dec, '}'); err != nil {
		return "", err
	}
	if !foundEntries {
		return "", errors.New("catalog object must contain items, downloads, or packages")
	}
	return strings.TrimSpace(feedName), nil
}

func skipJSONContainer(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("catalog payload is truncated JSON (unclosed container)")
			}
			return fmt.Errorf("catalog payload is corrupt or truncated JSON: %w", err)
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); ok && (d == '{' || d == '[') {
		return skipJSONContainer(dec)
	}
	return nil
}

func (e *Engine) getFeedLock(key string) *sync.Mutex {
	actual, _ := e.feedLocks.LoadOrStore(key, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

func (e *Engine) SearchFeed(ctx context.Context, src FeedSource, cacheDir string, q SearchQuery, scanCap int) ([]Item, string, error) {
	items, warns, err := e.SearchFeedWithWarnings(ctx, src, cacheDir, q, scanCap)
	return items, strings.Join(warns, "; "), err
}

func (e *Engine) SearchFeedWithWarnings(ctx context.Context, src FeedSource, cacheDir string, q SearchQuery, scanCap int) ([]Item, []string, error) {
	sourceID := firstNonEmpty(src.ID, src.Name)

	if !isHTTPURL(src.URL) {
		f, err := os.Open(src.URL)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		items, parseWarns, err := streamSearchAnyFeed(f, sourceID, q, scanCap)
		return items, parseWarns, err
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, nil, err
	}

	key := feedCacheKey(src.URL)
	mu := e.getFeedLock(key)
	mu.Lock()
	defer mu.Unlock()

	dataPath := filepath.Join(cacheDir, key+".json")
	metaPath := filepath.Join(cacheDir, key+".meta.json")

	meta := readFeedMeta(metaPath)
	ttl := parseFeedTTL(src.CacheTTL)

	var syncErr error
	_, statErr := os.Stat(dataPath)
	cacheFresh := statErr == nil && !meta.FetchedAt.IsZero() && ttl > 0 && time.Since(meta.FetchedAt) < ttl
	if !cacheFresh {
		syncErr = e.syncRemoteFeed(ctx, src.URL, dataPath, metaPath, meta)
	}

	f, openErr := os.Open(dataPath)
	if openErr != nil {
		if syncErr != nil {
			return nil, nil, syncErr
		}
		return nil, nil, openErr
	}
	defer f.Close()

	items, parseWarns, parseErr := streamSearchAnyFeed(f, sourceID, q, scanCap)
	if parseErr != nil {
		return nil, nil, parseErr
	}

	var warnings []string
	if syncErr != nil {
		for i := range items {
			items[i].Stale = true
		}
		warnings = append(warnings, fmt.Sprintf("served stale cache (sync failed: %v)", syncErr))
	}
	warnings = append(warnings, parseWarns...)
	return items, warnings, nil
}

func isHTTPURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func parseFeedTTL(raw string) time.Duration {
	if strings.TrimSpace(raw) == "" {
		return defaultFeedCacheTTL
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
		return d
	}
	return defaultFeedCacheTTL
}

func (e *Engine) syncRemoteFeed(ctx context.Context, feedURL, dataPath, metaPath string, meta feedCacheMeta) error {
	reqCtx, cancel := context.WithTimeout(ctx, feedSyncTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, feedURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent())
	if _, err := os.Stat(dataPath); err == nil {
		if meta.ETag != "" {
			req.Header.Set("If-None-Match", meta.ETag)
		}
		if meta.LastModified != "" {
			req.Header.Set("If-Modified-Since", meta.LastModified)
		}
	}

	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		meta.URL = feedURL
		if etag := resp.Header.Get("ETag"); etag != "" {
			meta.ETag = etag
		}
		if lm := resp.Header.Get("Last-Modified"); lm != "" {
			meta.LastModified = lm
		}
		meta.FetchedAt = time.Now().UTC()
		metaBytes, _ := json.MarshalIndent(meta, "", "  ")
		_ = writeFileAtomic(metaPath, metaBytes)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("feed http status %d", resp.StatusCode)
	}

	if err := writeFeedAtomic(dataPath, resp.Body, maxFeedBytes); err != nil {
		return err
	}

	newMeta := feedCacheMeta{
		URL:          feedURL,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		FetchedAt:    time.Now().UTC(),
	}
	metaBytes, _ := json.MarshalIndent(newMeta, "", "  ")
	_ = writeFileAtomic(metaPath, metaBytes)
	return nil
}

func feedCacheKey(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:12])
}

func readFeedMeta(path string) feedCacheMeta {
	var m feedCacheMeta
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func atomicWriteFile(target, prefix string, writeFn func(tmp *os.File) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), prefix)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := writeFn(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeFileAtomic(target string, data []byte) error {
	return atomicWriteFile(target, ".pkgdex-meta-*", func(tmp *os.File) error {
		_, err := tmp.Write(data)
		return err
	})
}

func writeFeedAtomic(target string, r io.Reader, limit int64) error {
	return atomicWriteFile(target, ".pkgdex-tmp-*", func(tmp *os.File) error {
		br := bufio.NewReader(r)
		var src io.Reader = br
		copyLimit := limit
		var gz *gzip.Reader
		if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
			gz, err = gzip.NewReader(io.LimitReader(br, limit))
			if err != nil {
				return fmt.Errorf("invalid gzip feed: %w", err)
			}
			src = gz
			copyLimit = maxFeedDecompressedBytes
		}

		n, err := io.Copy(tmp, io.LimitReader(src, copyLimit+1))
		if gz != nil {
			if closeErr := gz.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			return err
		}
		if n > copyLimit {
			return fmt.Errorf("feed exceeds %d bytes limit", copyLimit)
		}
		return validateFeedPayload(tmp, n)
	})
}

func validateFeedPayload(f *os.File, size int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var head [64]byte
	n, _ := f.Read(head[:])
	if isXMLPrefix(head[:n]) {
		return validateXMLStream(f, size)
	}
	return validateJSONStream(f, size)
}

func streamSearchAnyFeed(r io.Reader, sourceID string, q SearchQuery, scanCap int) ([]Item, []string, error) {
	br, closeFn, err := openDecodedJSONReader(r)
	if err != nil {
		return nil, nil, err
	}
	defer closeFn()

	if head, err := br.Peek(64); (err == nil || errors.Is(err, io.EOF)) && isXMLPrefix(head) {
		items, xerr := StreamSearchXMLFeed(br, sourceID, q, scanCap)
		return items, nil, xerr
	}
	return streamSearchDecodedJSON(br, sourceID, q, scanCap)
}

// validateJSONStream validates a single complete JSON object or array in O(1) memory before replacing a cached feed.
func validateJSONStream(f *os.File, size int64) error {
	if size < 2 {
		return errors.New("feed payload is empty or truncated")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var bom [3]byte
	n, _ := f.Read(bom[:])
	if !(n == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}

	dec := json.NewDecoder(f)
	firstTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("feed payload is not valid JSON: %w", err)
	}
	firstDelim, ok := firstTok.(json.Delim)
	if !ok || (firstDelim != '{' && firstDelim != '[') {
		return errors.New("feed payload root must be a JSON object or array")
	}

	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("feed payload is truncated JSON (unclosed container)")
			}
			return fmt.Errorf("feed payload is corrupt or truncated JSON: %w", err)
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}

	if extra, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("feed payload has trailing corrupt data: %w", err)
		}
		return fmt.Errorf("feed payload contains unexpected trailing JSON token %v", extra)
	}
	return nil
}

// SaveFeedsFile atomically persists feeds.json.
func SaveFeedsFile(path string, feeds []FeedSource) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if feeds == nil {
		feeds = []FeedSource{}
	}
	b, err := json.MarshalIndent(feeds, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}
