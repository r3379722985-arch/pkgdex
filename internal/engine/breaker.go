package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	defaultBreakerThreshold = 3
	defaultBreakerCooldown  = 5 * time.Minute
)

type breakerEntry struct {
	Failures  int       `json:"failures"`
	OpenUntil time.Time `json:"open_until,omitempty"`
}

// CircuitBreaker tracks consecutive per-source failures across runs to skip dead sources during cooldown.
type CircuitBreaker struct {
	mu        sync.Mutex
	path      string
	threshold int
	cooldown  time.Duration
	entries   map[string]breakerEntry
	dirty     bool
}

func LoadCircuitBreaker(cacheDir string) *CircuitBreaker {
	cb := &CircuitBreaker{
		threshold: defaultBreakerThreshold,
		cooldown:  defaultBreakerCooldown,
		entries:   make(map[string]breakerEntry),
	}
	if cacheDir == "" {
		return cb
	}
	cb.path = filepath.Join(cacheDir, "breaker.json")
	if b, err := os.ReadFile(cb.path); err == nil {
		_ = json.Unmarshal(b, &cb.entries)
		if cb.entries == nil {
			cb.entries = make(map[string]breakerEntry)
		}
	}
	return cb
}

func (cb *CircuitBreaker) Allow(sourceID string, now time.Time) (bool, time.Duration, int) {
	if cb == nil || sourceID == "" {
		return true, 0, 0
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()

	e, ok := cb.entries[sourceID]
	if !ok || e.OpenUntil.IsZero() {
		return true, 0, e.Failures
	}
	if now.Before(e.OpenUntil) {
		return false, e.OpenUntil.Sub(now), e.Failures
	}
	return true, 0, e.Failures
}

func (cb *CircuitBreaker) RecordSuccess(sourceID string) {
	if cb == nil || sourceID == "" {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if _, exists := cb.entries[sourceID]; exists {
		delete(cb.entries, sourceID)
		cb.dirty = true
	}
}

func (cb *CircuitBreaker) RecordFailure(sourceID string, now time.Time) {
	if cb == nil || sourceID == "" {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()

	e := cb.entries[sourceID]
	e.Failures++
	if e.Failures >= cb.threshold {
		e.OpenUntil = now.Add(cb.cooldown)
	}
	cb.entries[sourceID] = e
	cb.dirty = true
}

func (cb *CircuitBreaker) Save() error {
	return cb.SaveAt(time.Now())
}

// SaveAt persists circuit breaker state, pruning entries expired beyond one extra cooldown relative to now.
func (cb *CircuitBreaker) SaveAt(now time.Time) error {
	if cb == nil || cb.path == "" {
		return nil
	}
	cb.mu.Lock()
	if !cb.dirty {
		cb.mu.Unlock()
		return nil
	}
	snap := make(map[string]breakerEntry, len(cb.entries))
	for k, v := range cb.entries {
		if !v.OpenUntil.IsZero() && now.After(v.OpenUntil.Add(cb.cooldown)) {
			delete(cb.entries, k)
			continue
		}
		snap[k] = v
	}
	cb.dirty = false
	cb.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(cb.path), 0o755); err != nil {
		cb.mu.Lock()
		cb.dirty = true
		cb.mu.Unlock()
		return err
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		cb.mu.Lock()
		cb.dirty = true
		cb.mu.Unlock()
		return err
	}
	if err := writeFileAtomic(cb.path, b); err != nil {
		cb.mu.Lock()
		cb.dirty = true
		cb.mu.Unlock()
		return err
	}
	return nil
}

// BreakerStatus describes the current health state of a tracked source.
type BreakerStatus struct {
	SourceID     string     `json:"source_id"`
	Failures     int        `json:"failures"`
	Open         bool       `json:"open"`
	OpenUntil    *time.Time `json:"open_until,omitempty"`
	RemainingSec int64      `json:"remaining_sec,omitempty"`
}

// Snapshot returns a deterministic health overview of all sources currently tracked by the breaker.
func (cb *CircuitBreaker) Snapshot(now time.Time) []BreakerStatus {
	if cb == nil {
		return nil
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()

	out := make([]BreakerStatus, 0, len(cb.entries))
	for id, e := range cb.entries {
		st := BreakerStatus{
			SourceID: id,
			Failures: e.Failures,
		}
		if !e.OpenUntil.IsZero() && now.Before(e.OpenUntil) {
			st.Open = true
			t := e.OpenUntil.UTC()
			st.OpenUntil = &t
			st.RemainingSec = int64(e.OpenUntil.Sub(now).Seconds())
			if st.RemainingSec < 1 {
				st.RemainingSec = 1
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SourceID < out[j].SourceID
	})
	return out
}

// Reset clears circuit state for sourceID, or all sources when sourceID is empty.
func (cb *CircuitBreaker) Reset(sourceID string) {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if sourceID == "" {
		if len(cb.entries) > 0 {
			cb.entries = make(map[string]breakerEntry)
			cb.dirty = true
		}
		return
	}
	if _, ok := cb.entries[sourceID]; ok {
		delete(cb.entries, sourceID)
		cb.dirty = true
	}
}
