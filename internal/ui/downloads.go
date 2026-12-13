package ui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pkgdex/internal/engine"
)

type DownloadTask struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	URL         string    `json:"url"`
	OutputPath  string    `json:"output_path"`
	Status      string    `json:"status"` // queued | downloading | completed | failed | canceled
	Downloaded  int64     `json:"downloaded"`
	Total       int64     `json:"total"`
	SpeedBPS    int64     `json:"speed_bps"`
	Chunks      int       `json:"chunks"`
	SHA256      string    `json:"sha256,omitempty"`
	Verified    bool      `json:"verified"`
	Error       string    `json:"error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
}

type sseEvent struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type DownloadManager struct {
	mu          sync.RWMutex
	tasks       map[string]*DownloadTask
	cancels     map[string]context.CancelFunc
	activePaths map[string]struct{}
	downloadDir string
	engOpts     engine.Options

	subMu     sync.Mutex
	subs      map[chan []byte]struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func NewDownloadManager(downloadDir string, engOpts engine.Options) *DownloadManager {
	return &DownloadManager{
		tasks:       make(map[string]*DownloadTask),
		cancels:     make(map[string]context.CancelFunc),
		activePaths: make(map[string]struct{}),
		downloadDir: downloadDir,
		engOpts:     engOpts,
		subs:        make(map[chan []byte]struct{}),
		done:        make(chan struct{}),
	}
}

func (m *DownloadManager) Done() <-chan struct{} {
	return m.done
}

func (m *DownloadManager) Subscribe() chan []byte {
	ch := make(chan []byte, 32)
	m.subMu.Lock()
	m.subs[ch] = struct{}{}
	m.subMu.Unlock()
	return ch
}

func (m *DownloadManager) Unsubscribe(ch chan []byte) {
	m.subMu.Lock()
	delete(m.subs, ch)
	m.subMu.Unlock()
	close(ch)
}

func (m *DownloadManager) broadcast(ev sseEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	m.subMu.Lock()
	for ch := range m.subs {
		select {
		case ch <- b:
		default:
		}
	}
	m.subMu.Unlock()
}

func (m *DownloadManager) List() []DownloadTask {
	m.mu.RLock()
	out := make([]DownloadTask, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, *t)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (m *DownloadManager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cnt := 0
	for _, t := range m.tasks {
		if t.Status == "queued" || t.Status == "downloading" {
			cnt++
		}
	}
	return cnt
}

func (m *DownloadManager) Start(title string, uris []string, filename, expectedSHA, checksumURL string, conns int) (DownloadTask, error) {
	var validURIs []string
	for _, u := range uris {
		s := strings.TrimSpace(u)
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			validURIs = append(validURIs, s)
		}
	}
	if len(validURIs) == 0 {
		return DownloadTask{}, errors.New("at least one http/https URL is required")
	}

	safeName := sanitizeOutputFilename(filename, validURIs[0])
	if title == "" {
		title = safeName
	}
	if conns <= 0 {
		conns = 4
	}
	if conns > 8 {
		conns = 8
	}

	id := randomHex(8)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)

	m.mu.Lock()
	outPath := m.reserveUniquePathLocked(safeName)
	task := &DownloadTask{
		ID:         id,
		Title:      strings.TrimSpace(title),
		URL:        validURIs[0],
		OutputPath: outPath,
		Status:     "downloading",
		Total:      -1,
		Chunks:     conns,
		CreatedAt:  time.Now().UTC(),
	}
	m.tasks[id] = task
	m.cancels[id] = cancel
	m.activePaths[strings.ToLower(outPath)] = struct{}{}
	snap := *task
	m.mu.Unlock()

	m.broadcast(sseEvent{Type: "download", Data: snap})

	go m.runTask(ctx, cancel, id, validURIs, safeName, outPath, strings.TrimSpace(expectedSHA), strings.TrimSpace(checksumURL), conns)
	return snap, nil
}

func (m *DownloadManager) runTask(
	ctx context.Context,
	cancel context.CancelFunc,
	id string,
	uris []string,
	originalName string,
	outPath string,
	expectedSHA string,
	checksumURL string,
	conns int,
) {
	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancels, id)
		delete(m.activePaths, strings.ToLower(outPath))
		m.mu.Unlock()
	}()

	eng := engine.NewEngineWithOptions(m.engOpts)
	defer eng.Close()

	var (
		lastEmit   time.Time
		lastBytes  int64
		startTime  = time.Now()
		progressMu sync.Mutex
	)

	progress := func(downloaded, total int64) {
		progressMu.Lock()
		now := time.Now()
		if !lastEmit.IsZero() && now.Sub(lastEmit) < 180*time.Millisecond && downloaded < total {
			progressMu.Unlock()
			return
		}
		dt := now.Sub(lastEmit).Seconds()
		var speed int64
		if dt > 0 && !lastEmit.IsZero() {
			speed = int64(float64(downloaded-lastBytes) / dt)
		} else if el := now.Sub(startTime).Seconds(); el > 0 {
			speed = int64(float64(downloaded) / el)
		}
		lastEmit = now
		lastBytes = downloaded
		progressMu.Unlock()

		m.mu.Lock()
		t, ok := m.tasks[id]
		if !ok {
			m.mu.Unlock()
			return
		}
		t.Downloaded = downloaded
		t.Total = total
		t.SpeedBPS = speed
		snap := *t
		m.mu.Unlock()
		m.broadcast(sseEvent{Type: "download", Data: snap})
	}

	var (
		res engine.DownloadResult
		err error
	)
	if expectedSHA == "" && checksumURL != "" {
		resolved, cerr := eng.ResolveChecksum(ctx, checksumURL, originalName, engine.InferDownloadFilename(uris[0]))
		if cerr != nil {
			err = fmt.Errorf("resolve checksum: %w", cerr)
		} else {
			expectedSHA = resolved
		}
	}
	if err == nil {
		res, err = eng.DownloadWithOptions(ctx, uris, outPath, engine.DownloadOptions{
			Connections:    conns,
			ExpectedSHA256: expectedSHA,
			Progress:       progress,
		})
	}

	m.mu.Lock()
	t, ok := m.tasks[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	t.CompletedAt = time.Now().UTC()
	t.SpeedBPS = 0
	if err != nil {
		if errors.Is(err, context.Canceled) {
			t.Status = "canceled"
			t.Error = "canceled by user"
		} else {
			t.Status = "failed"
			t.Error = err.Error()
		}
	} else {
		t.Status = "completed"
		t.URL = res.URL
		t.OutputPath = res.OutputPath
		t.Downloaded = res.Bytes
		t.Total = res.Bytes
		t.Chunks = res.Chunks
		t.SHA256 = res.SHA256
		t.Verified = expectedSHA != ""
	}
	snap := *t
	m.mu.Unlock()

	m.broadcast(sseEvent{Type: "download", Data: snap})
}

func (m *DownloadManager) Cancel(id string) bool {
	m.mu.Lock()
	cancel, ok := m.cancels[id]
	m.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

func (m *DownloadManager) ClearFinished() int {
	m.mu.Lock()
	removed := 0
	for id, t := range m.tasks {
		if t.Status == "completed" || t.Status == "failed" || t.Status == "canceled" {
			delete(m.tasks, id)
			removed++
		}
	}
	m.mu.Unlock()
	if removed > 0 {
		m.broadcast(sseEvent{Type: "downloads_snapshot", Data: m.List()})
	}
	return removed
}

func (m *DownloadManager) Shutdown() {
	m.closeOnce.Do(func() {
		close(m.done)
	})
	m.mu.Lock()
	for _, c := range m.cancels {
		c()
	}
	m.mu.Unlock()
}

func sanitizeOutputFilename(rawName, fallbackURL string) string {
	name := strings.TrimSpace(rawName)
	if name == "" {
		if u, err := url.Parse(fallbackURL); err == nil {
			base := path.Base(u.Path)
			if dec, derr := url.PathUnescape(base); derr == nil {
				base = dec
			}
			name = base
		}
	}
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 0x20 || r == 0x7f:
			continue
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ".")
	if out == "" || out == "." || out == ".." {
		return fmt.Sprintf("pkgdex-%s.bin", randomHex(4))
	}
	return out
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func (m *DownloadManager) reserveUniquePathLocked(safeName string) string {
	base := filepath.Join(m.downloadDir, safeName)
	if !m.isPathInUseLocked(base) {
		return base
	}
	ext := filepath.Ext(safeName)
	stem := strings.TrimSuffix(safeName, ext)
	for i := 2; i <= 999; i++ {
		cand := filepath.Join(m.downloadDir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if !m.isPathInUseLocked(cand) {
			return cand
		}
	}
	return filepath.Join(m.downloadDir, fmt.Sprintf("%s-%s%s", stem, randomHex(3), ext))
}

func (m *DownloadManager) isPathInUseLocked(p string) bool {
	if _, active := m.activePaths[strings.ToLower(p)]; active {
		return true
	}
	if _, err := os.Stat(p); err == nil {
		return true
	}
	if _, err := os.Stat(p + ".part"); err == nil {
		return true
	}
	return false
}
