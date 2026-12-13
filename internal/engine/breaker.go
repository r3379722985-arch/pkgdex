package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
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
