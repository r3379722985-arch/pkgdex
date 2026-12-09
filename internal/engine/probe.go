package engine

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

const probePerURLTimeout = 5 * time.Second

type ProbeStatus int

const (
	ProbeDead ProbeStatus = iota
	ProbeUnknown
	ProbeAlive
)

// ProbeURLStatus checks link liveness via HEAD, falling back to GET Range: bytes=0-0 on 400/403/405/501.
// 429 and transient 5xx responses return ProbeUnknown (kept rather than falsely dropped).
func (e *Engine) ProbeURLStatus(ctx context.Context, rawURL string) ProbeStatus {
	if !isHTTPURL(rawURL) {
		return ProbeAlive
	}

	headCtx, cancelHead := context.WithTimeout(ctx, probePerURLTimeout)
	status, ok := e.doProbe(headCtx, http.MethodHead, rawURL, false)
	cancelHead()
	if !ok {
		if ctx.Err() != nil {
			return ProbeUnknown
		}
		return ProbeDead
	}
	if res := classifyProbeStatus(status); res != ProbeDead {
		return res
	}
	switch status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		getCtx, cancelGet := context.WithTimeout(ctx, probePerURLTimeout)
		status, ok = e.doProbe(getCtx, http.MethodGet, rawURL, true)
		cancelGet()
		if !ok {
			if ctx.Err() != nil {
				return ProbeUnknown
			}
			return ProbeDead
		}
		return classifyProbeStatus(status)
	}
	return ProbeDead
}

func (e *Engine) ProbeURL(ctx context.Context, rawURL string) bool {
	return e.ProbeURLStatus(ctx, rawURL) != ProbeDead
}

func classifyProbeStatus(code int) ProbeStatus {
	switch {
	case code >= 200 && code < 400:
		return ProbeAlive
	case code == http.StatusTooManyRequests,
		code == http.StatusInternalServerError,
		code == http.StatusBadGateway,
		code == http.StatusServiceUnavailable,
		code == http.StatusGatewayTimeout:
		return ProbeUnknown
	default:
		return ProbeDead
	}
}

func (e *Engine) doProbe(ctx context.Context, method, rawURL string, useRange bool) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", UserAgent())
	if useRange {
		req.Header.Set("Range", "bytes=0-0")
	}

	resp, err := e.Client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return resp.StatusCode, true
}

// FilterAlive probes all items concurrently while preserving rank order.
func (e *Engine) FilterAlive(ctx context.Context, items []Item, concurrency int) ([]Item, int) {
	return e.FilterAliveLimit(ctx, items, concurrency, 0)
}

// FilterAliveLimit probes items in ranked batches and stops early once maxKeep surviving items are collected.
// If all direct URIs are dead, it falls back to probing PageURL before dropping an item.
func (e *Engine) FilterAliveLimit(ctx context.Context, items []Item, concurrency, maxKeep int) ([]Item, int) {
	if len(items) == 0 {
		return items, 0
	}
	if concurrency <= 0 {
		concurrency = 8
	}

	batchSize := len(items)
	if maxKeep > 0 {
		batchSize = maxKeep
		if batchSize < concurrency {
			batchSize = concurrency
		}
	}

	out := make([]Item, 0, len(items))
	dropped := 0

	for start := 0; start < len(items); start += batchSize {
		end := start + batchSize
		if end > len(items) {
			end = len(items)
		}
		chunk := items[start:end]
		kept, updated := e.probeBatch(ctx, chunk, concurrency)
		for i, ok := range kept {
			if ok {
				out = append(out, updated[i])
				if maxKeep > 0 && len(out) >= maxKeep {
					return out, dropped
				}
			} else {
				dropped++
			}
		}
	}
	return out, dropped
}

func (e *Engine) probeBatch(ctx context.Context, chunk []Item, concurrency int) ([]bool, []Item) {
	sem := make(chan struct{}, concurrency)
	kept := make([]bool, len(chunk))
	updated := make([]Item, len(chunk))
	copy(updated, chunk)

	var wg sync.WaitGroup
	for i := range updated {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				kept[idx] = true
				return
			}

			it := updated[idx]
			if len(it.URIs) > 0 {
				var aliveURIs []string
				for _, u := range it.URIs {
					if e.ProbeURL(ctx, u) {
						aliveURIs = append(aliveURIs, u)
					}
				}
				if len(aliveURIs) > 0 {
					it.URIs = aliveURIs
					updated[idx] = it
					kept[idx] = true
					return
				}
				if it.PageURL != "" && e.ProbeURL(ctx, it.PageURL) {
					it.URIs = nil
					updated[idx] = it
					kept[idx] = true
				}
				return
			}

			if it.PageURL != "" && e.ProbeURL(ctx, it.PageURL) {
				kept[idx] = true
			}
		}()
	}
	wg.Wait()
	return kept, updated
}
