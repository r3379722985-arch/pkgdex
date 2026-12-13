package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	defaultMaxDownloadConns = 8
	minParallelDownloadSize = 256 << 10 // 256 KiB minimum to split into parallel Range chunks
	maxChecksumFileBytes    = 1 << 20   // 1 MiB cap for SHA256SUMS / .sha256 files
)

var errSHA256Mismatch = errors.New("sha256 mismatch")

type DownloadOptions struct {
	Connections    int                           // Parallel HTTP Range connections (<=1 disables chunking)
	ExpectedSHA256 string                        // Optional 64-char hex SHA-256
	Progress       func(downloaded, total int64) // Optional progress callback
}

type DownloadResult struct {
	URL        string `json:"url"`
	OutputPath string `json:"output_path"`
	Bytes      int64  `json:"bytes"`
	SHA256     string `json:"sha256"`
	Resumed    bool   `json:"resumed"`
	Chunks     int    `json:"chunks"`
}

// Download fetches a file trying uris in order, supporting HTTP Range resume via .part files
// and streaming SHA-256 integrity verification before atomically promoting to outPath.
func (e *Engine) Download(
	ctx context.Context,
	uris []string,
	outPath string,
	expectedSHA256 string,
	progress func(downloaded, total int64),
) (DownloadResult, error) {
	return e.DownloadWithOptions(ctx, uris, outPath, DownloadOptions{
		Connections:    1,
		ExpectedSHA256: expectedSHA256,
		Progress:       progress,
	})
}

// DownloadWithOptions supports parallel HTTP Range chunked downloads (when Connections > 1 and the server
// advertises Accept-Ranges: bytes) with transparent fallback to single-stream Range resume and mirror failover.
func (e *Engine) DownloadWithOptions(
	ctx context.Context,
	uris []string,
	outPath string,
	opts DownloadOptions,
) (DownloadResult, error) {
	expectedSHA256 := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if expectedSHA256 != "" {
		if decoded, err := hex.DecodeString(expectedSHA256); err != nil || len(decoded) != sha256.Size {
			return DownloadResult{}, fmt.Errorf("invalid expected sha256 %q: must be 64 hex chars", expectedSHA256)
		}
	}

	conns := opts.Connections
	if conns > defaultMaxDownloadConns {
		conns = defaultMaxDownloadConns
	}

	var httpURIs []string
	for _, u := range uris {
		u = strings.TrimSpace(u)
		if isHTTPURL(u) {
			httpURIs = append(httpURIs, u)
		}
	}
	if len(httpURIs) == 0 {
		return DownloadResult{}, errors.New("no http/https download URLs provided")
	}

	outPath = ResolveDownloadOutPath(outPath, httpURIs[0])
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return DownloadResult{}, err
		}
	}

	var lastErr error
	allowResume := true
	for _, u := range httpURIs {
		if ctx.Err() != nil {
			return DownloadResult{}, ctx.Err()
		}

		// Attempt concurrent multi-part download only when no prior .part resume file exists.
		if conns > 1 {
			if _, statErr := os.Stat(outPath + ".part"); os.IsNotExist(statErr) {
				if totalSize, validator, strongETag, ok := e.probeRangeSupport(ctx, u); ok && totalSize >= minParallelDownloadSize {
					res, err := e.downloadParallel(ctx, u, outPath, totalSize, conns, validator, strongETag, expectedSHA256, opts.Progress)
					if err == nil {
						return res, nil
					}
					if ctx.Err() != nil {
						return DownloadResult{}, ctx.Err()
					}
					if errors.Is(err, errSHA256Mismatch) {
						lastErr = fmt.Errorf("uri %s: %w", u, err)
						continue
					}
					// Fall through to single-stream download on parallel range/validator failure.
				}
			}
		}

		res, wrotePart, err := e.downloadWithResumeFallback(ctx, u, outPath, expectedSHA256, allowResume, opts.Progress)
		if err == nil {
			if res.Chunks == 0 {
				res.Chunks = 1
			}
			return res, nil
		}
		if wrotePart {
			allowResume = false
		}
		lastErr = fmt.Errorf("uri %s: %w", u, err)
	}
	return DownloadResult{}, lastErr
}

func extractStrongETag(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		return ""
	}
	return s
}

func (e *Engine) probeRangeSupport(ctx context.Context, rawURL string) (totalSize int64, ifRange string, strongETag string, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return 0, "", "", false
	}
	req.Header.Set("User-Agent", UserAgent())
	resp, err := e.Client.Do(req)
	if err != nil {
		return 0, "", "", false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.ContentLength <= 0 {
		return 0, "", "", false
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Accept-Ranges")), "bytes") {
		return 0, "", "", false
	}
	strongETag = extractStrongETag(resp.Header.Get("ETag"))
	if strongETag != "" {
		ifRange = strongETag
	} else if lm := strings.TrimSpace(resp.Header.Get("Last-Modified")); lm != "" {
		ifRange = lm
	}
	return resp.ContentLength, ifRange, strongETag, true
}

func (e *Engine) downloadParallel(
	ctx context.Context,
	rawURL string,
	outPath string,
	totalSize int64,
	conns int,
	ifRange string,
	strongETag string,
	expectedSHA256 string,
	progress func(downloaded, total int64),
) (DownloadResult, error) {
	partPath := outPath + ".part"
	f, err := os.OpenFile(partPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return DownloadResult{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	if err := f.Truncate(totalSize); err != nil {
		_ = f.Close()
		return DownloadResult{}, err
	}

	chunkSize := (totalSize + int64(conns) - 1) / int64(conns)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		downloaded atomic.Int64
		firstErr   error
		errMu      sync.Mutex
		progMu     sync.Mutex
		wg         sync.WaitGroup
	)
	setErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}

	actualChunks := 0
	for i := 0; i < conns; i++ {
		start := int64(i) * chunkSize
		if start >= totalSize {
			break
		}
		end := start + chunkSize - 1
		if end >= totalSize {
			end = totalSize - 1
		}
		actualChunks++
		wg.Add(1)
		go func(s, en int64) {
			defer wg.Done()
			if err := e.fetchRangeChunk(runCtx, rawURL, f, s, en, totalSize, ifRange, strongETag, &downloaded, &progMu, progress); err != nil {
				setErr(err)
			}
		}(start, end)
	}
	wg.Wait()

	if firstErr != nil {
		_ = f.Close()
		return DownloadResult{}, firstErr
	}
	if got := downloaded.Load(); got != totalSize {
		_ = f.Close()
		return DownloadResult{}, fmt.Errorf("parallel download incomplete: got %d bytes, want %d", got, totalSize)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return DownloadResult{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return DownloadResult{}, err
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))

	if err := f.Sync(); err != nil {
		_ = f.Close()
		return DownloadResult{}, err
	}
	if err := f.Close(); err != nil {
		return DownloadResult{}, err
	}

	if expectedSHA256 != "" && actualSHA != expectedSHA256 {
		return DownloadResult{}, fmt.Errorf("%w: got %s, want %s", errSHA256Mismatch, actualSHA, expectedSHA256)
	}
	if err := os.Rename(partPath, outPath); err != nil {
		return DownloadResult{}, err
	}
	cleanup = false
	return DownloadResult{
		URL:        rawURL,
		OutputPath: outPath,
		Bytes:      totalSize,
		SHA256:     actualSHA,
		Resumed:    false,
		Chunks:     actualChunks,
	}, nil
}

func (e *Engine) fetchRangeChunk(
	ctx context.Context,
	rawURL string,
	f *os.File,
	start int64,
	end int64,
	totalSize int64,
	ifRange string,
	strongETag string,
	downloaded *atomic.Int64,
	progMu *sync.Mutex,
	progress func(downloaded, total int64),
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	if ifRange != "" {
		req.Header.Set("If-Range", ifRange)
	}

	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("expected 206 Partial Content for chunk %d-%d, got %d", start, end, resp.StatusCode)
	}
	if strongETag != "" {
		if gotETag := extractStrongETag(resp.Header.Get("ETag")); gotETag != "" && gotETag != strongETag {
			return fmt.Errorf("chunk %d-%d etag changed (%s != %s)", start, end, gotETag, strongETag)
		}
	}
	if cr := strings.TrimSpace(resp.Header.Get("Content-Range")); cr != "" {
		crStart, crEnd, crTotal, ok := parseContentRange(cr)
		if !ok || crStart != start || crEnd != end || (crTotal > 0 && crTotal != totalSize) {
			return fmt.Errorf("unexpected Content-Range %q for chunk %d-%d", cr, start, end)
		}
	}

	expectedLen := end - start + 1
	var written int64
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if written+int64(n) > expectedLen {
				return fmt.Errorf("chunk %d-%d overflowed expected size %d", start, end, expectedLen)
			}
			if _, werr := f.WriteAt(buf[:n], start+written); werr != nil {
				return werr
			}
			written += int64(n)
			cur := downloaded.Add(int64(n))
			if progress != nil {
				progMu.Lock()
				progress(cur, totalSize)
				progMu.Unlock()
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return rerr
		}
	}
	if written != expectedLen {
		return fmt.Errorf("chunk %d-%d truncated: got %d, want %d", start, end, written, expectedLen)
	}
	return nil
}

// ResolveDownloadOutPath expands an empty or directory outPath using the filename inferred from firstURL.
func ResolveDownloadOutPath(outPath, firstURL string) string {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return InferDownloadFilename(firstURL)
	}
	if strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, "\\") {
		return filepath.Join(outPath, InferDownloadFilename(firstURL))
	}
	if st, err := os.Stat(outPath); err == nil && st.IsDir() {
		return filepath.Join(outPath, InferDownloadFilename(firstURL))
	}
	return outPath
}

var errRetryFreshDownload = errors.New("retry fresh download")

func (e *Engine) downloadWithResumeFallback(
	ctx context.Context,
	rawURL string,
	outPath string,
	expectedSHA256 string,
	allowResume bool,
	progress func(downloaded, total int64),
) (DownloadResult, bool, error) {
	res, wrotePart, err := e.downloadOnce(ctx, rawURL, outPath, expectedSHA256, allowResume, progress)
	if errors.Is(err, errRetryFreshDownload) {
		return e.downloadOnce(ctx, rawURL, outPath, expectedSHA256, false, progress)
	}
	return res, wrotePart, err
}

func parseContentRange(raw string) (start, end, total int64, ok bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || !strings.EqualFold(s[:6], "bytes ") {
		return 0, 0, 0, false
	}
	rangePart, totalPart, found := strings.Cut(strings.TrimSpace(s[6:]), "/")
	if !found {
		return 0, 0, 0, false
	}
	startStr, endStr, found := strings.Cut(strings.TrimSpace(rangePart), "-")
	if !found {
		return 0, 0, 0, false
	}
	st, err1 := strconv.ParseInt(strings.TrimSpace(startStr), 10, 64)
	en, err2 := strconv.ParseInt(strings.TrimSpace(endStr), 10, 64)
	if err1 != nil || err2 != nil || st < 0 || en < st {
		return 0, 0, 0, false
	}
	totalStr := strings.TrimSpace(totalPart)
	if totalStr == "*" {
		return st, en, -1, true
	}
	tot, err3 := strconv.ParseInt(totalStr, 10, 64)
	if err3 != nil || tot <= 0 || en >= tot {
		return 0, 0, 0, false
	}
	return st, en, tot, true
}

func (e *Engine) downloadOnce(
	ctx context.Context,
	rawURL string,
	outPath string,
	expectedSHA256 string,
	allowResume bool,
	progress func(downloaded, total int64),
) (DownloadResult, bool, error) {
	partPath := outPath + ".part"
	var existingSize int64
	if allowResume {
		if st, err := os.Stat(partPath); err == nil && !st.IsDir() {
			existingSize = st.Size()
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return DownloadResult{}, false, err
	}
	req.Header.Set("User-Agent", UserAgent())
	if existingSize > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existingSize))
	}

	resp, err := e.Client.Do(req)
	if err != nil {
		return DownloadResult{}, false, err
	}
	defer resp.Body.Close()

	// Close this response via defer and signal caller to retry once from byte 0 on 416.
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && allowResume && existingSize > 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = os.Remove(partPath)
		return DownloadResult{}, false, errRetryFreshDownload
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return DownloadResult{}, false, fmt.Errorf("http status %d", resp.StatusCode)
	}

	resumed := existingSize > 0 && resp.StatusCode == http.StatusPartialContent
	expectedTotal := int64(-1)
	if resumed {
		if cr := strings.TrimSpace(resp.Header.Get("Content-Range")); cr != "" {
			start, end, total, ok := parseContentRange(cr)
			if !ok || start != existingSize || (total >= 0 && end+1 != total) {
				_ = os.Remove(partPath)
				return DownloadResult{}, false, errRetryFreshDownload
			}
			expectedTotal = total
		}
	}

	h := sha256.New()
	var f *os.File
	var written int64
	wrotePart := false
	if resumed {
		f, err = os.OpenFile(partPath, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			return DownloadResult{}, false, err
		}
		if st, serr := f.Stat(); serr == nil && st.Size() > existingSize {
			if terr := f.Truncate(existingSize); terr != nil {
				_ = f.Close()
				return DownloadResult{}, false, terr
			}
		}
		// Hash the existing prefix once, positioning cursor at EOF for appending.
		copied, herr := io.CopyN(h, f, existingSize)
		if herr != nil || copied != existingSize {
			_ = f.Close()
			_ = os.Remove(partPath)
			return DownloadResult{}, false, errRetryFreshDownload
		}
		written = existingSize
	} else {
		f, err = os.OpenFile(partPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return DownloadResult{}, false, err
		}
		wrotePart = true
	}

	total := expectedTotal
	if total < 0 && resp.ContentLength >= 0 {
		total = written + resp.ContentLength
	}

	// Stream directly to disk and SHA-256 hasher in a single pass.
	dst := io.MultiWriter(f, h)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				_ = f.Close()
				return DownloadResult{}, wrotePart, werr
			}
			wrotePart = true
			written += int64(n)
			if progress != nil {
				progress(written, total)
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = f.Close()
			return DownloadResult{}, wrotePart, rerr
		}
	}

	if expectedTotal >= 0 && written != expectedTotal {
		_ = f.Close()
		_ = os.Remove(partPath)
		if resumed {
			return DownloadResult{}, false, errRetryFreshDownload
		}
		return DownloadResult{}, false, fmt.Errorf("incomplete download: got %d bytes, want %d", written, expectedTotal)
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return DownloadResult{}, wrotePart, err
	}
	if err := f.Close(); err != nil {
		return DownloadResult{}, wrotePart, err
	}

	if expectedSHA256 != "" && actualSHA != expectedSHA256 {
		_ = os.Remove(partPath)
		if resumed {
			return DownloadResult{}, false, errRetryFreshDownload
		}
		return DownloadResult{}, false, fmt.Errorf("%w: got %s, want %s", errSHA256Mismatch, actualSHA, expectedSHA256)
	}

	if err := os.Rename(partPath, outPath); err != nil {
		return DownloadResult{}, wrotePart, err
	}
	return DownloadResult{
		URL:        rawURL,
		OutputPath: outPath,
		Bytes:      written,
		SHA256:     actualSHA,
		Resumed:    resumed,
	}, false, nil
}

// InferDownloadFilename extracts a sanitized filename from rawURL's path component (ignoring query/fragment).
func InferDownloadFilename(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		base := path.Base(u.Path)
		if decoded, derr := url.PathUnescape(base); derr == nil {
			base = decoded
		}
		base = sanitizeFilename(base)
		if base != "" {
			return base
		}
	}
	return "download.bin"
}

func sanitizeFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "." || raw == ".." || raw == "/" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r < 0x20 || r == 0x7f:
			continue
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Trim(strings.TrimSpace(b.String()), ".")
}

// ResolveChecksumFromURL fetches a SHA256SUMS / .sha256 manifest from checksumURL and extracts the
// 64-char hex SHA-256 matching targetFilename (supports GNU sha256sum, BSD SHA256, and single-hash files).
func (e *Engine) ResolveChecksumFromURL(ctx context.Context, checksumURL, targetFilename string) (string, error) {
	return e.ResolveChecksum(ctx, checksumURL, targetFilename)
}

// ResolveChecksum fetches checksumURL once and tries candidate target filenames in order against the manifest.
func (e *Engine) ResolveChecksum(ctx context.Context, checksumURL string, targetFilenames ...string) (string, error) {
	if !isHTTPURL(checksumURL) {
		return "", fmt.Errorf("checksum url must use http or https: %q", checksumURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", UserAgent())
	res, err := e.doFetchBody(req, nil, maxChecksumFileBytes)
	if err != nil {
		return "", err
	}
	var lastErr error
	seen := make(map[string]struct{}, len(targetFilenames))
	for _, cand := range targetFilenames {
		c := strings.TrimSpace(cand)
		if c == "" {
			continue
		}
		key := strings.ToLower(c)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		h, perr := ParseSHA256Manifest(res.Body, c)
		if perr == nil {
			return h, nil
		}
		lastErr = perr
	}
	if lastErr != nil {
		return "", lastErr
	}
	return ParseSHA256Manifest(res.Body, "")
}

// ParseSHA256Manifest parses GNU sha256sum, BSD SHA256 (file) = hex, or single-line raw .sha256 content.
func ParseSHA256Manifest(data []byte, targetFilename string) (string, error) {
	targetBase := strings.ToLower(strings.TrimSpace(filepath.Base(strings.ReplaceAll(targetFilename, "\\", "/"))))
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})))

	var singleHex string
	nonEmpty := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		nonEmpty++

		// BSD format: SHA256 (filename) = <hex>
		if strings.HasPrefix(strings.ToUpper(line), "SHA256") {
			if lp := strings.IndexByte(line, '('); lp >= 0 {
				if rp := strings.IndexByte(line[lp+1:], ')'); rp >= 0 {
					fname := strings.TrimSpace(line[lp+1 : lp+1+rp])
					rest := strings.TrimSpace(line[lp+1+rp+1:])
					if strings.HasPrefix(rest, "=") {
						h := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(rest, "=")))
						if isValidSHA256Hex(h) {
							if targetBase == "" || strings.EqualFold(filepath.Base(strings.ReplaceAll(fname, "\\", "/")), targetBase) {
								return h, nil
							}
						}
					}
				}
			}
		}

		// GNU format: <hex>  <filename> or <hex> *<filename> or bare <hex>
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		h := strings.ToLower(strings.TrimPrefix(fields[0], "sha256:"))
		if !isValidSHA256Hex(h) {
			continue
		}
		if len(fields) == 1 {
			singleHex = h
			continue
		}
		fname := strings.TrimLeft(fields[len(fields)-1], "*")
		fnameBase := strings.ToLower(filepath.Base(strings.ReplaceAll(fname, "\\", "/")))
		if targetBase != "" && fnameBase == targetBase {
			return h, nil
		}
	}
	if nonEmpty == 1 && singleHex != "" {
		return singleHex, nil
	}
	return "", fmt.Errorf("no matching sha256 entry found for %q", targetBase)
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
