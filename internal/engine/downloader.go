package engine

import (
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
)

type DownloadResult struct {
	URL        string
	OutputPath string
	Bytes      int64
	SHA256     string
	Resumed    bool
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
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if expectedSHA256 != "" {
		if decoded, err := hex.DecodeString(expectedSHA256); err != nil || len(decoded) != sha256.Size {
			return DownloadResult{}, fmt.Errorf("invalid expected sha256 %q: must be 64 hex chars", expectedSHA256)
		}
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

	outPath = resolveDownloadOutPath(outPath, httpURIs[0])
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
		res, wrotePart, err := e.downloadWithResumeFallback(ctx, u, outPath, expectedSHA256, allowResume, progress)
		if err == nil {
			return res, nil
		}
		// Never resume a different mirror on top of unverified bytes written by a failed mirror.
		if wrotePart {
			allowResume = false
		}
		lastErr = fmt.Errorf("uri %s: %w", u, err)
	}
	return DownloadResult{}, lastErr
}

func resolveDownloadOutPath(outPath, firstURL string) string {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return inferDownloadFilename(firstURL)
	}
	if strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, "\\") {
		return filepath.Join(outPath, inferDownloadFilename(firstURL))
	}
	if st, err := os.Stat(outPath); err == nil && st.IsDir() {
		return filepath.Join(outPath, inferDownloadFilename(firstURL))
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
		return DownloadResult{}, false, fmt.Errorf("sha256 mismatch: got %s, want %s", actualSHA, expectedSHA256)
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

func inferDownloadFilename(rawURL string) string {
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
