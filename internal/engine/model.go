package engine

import "time"

// Version is injected at build time via -ldflags "-X pkgdex/internal/engine.Version=..."
var Version = "2.0.3"

func UserAgent() string {
	return "pkgdex/" + Version
}

// Rule defines a single declarative YAML scraping rule (schema: 1).
type Rule struct {
	Schema    int                  `yaml:"schema"`
	ID        string               `yaml:"id"`
	Name      string               `yaml:"name"`
	Links     []string             `yaml:"links"`
	RateLimit RateLimitSpec        `yaml:"rate_limit"`
	Headers   map[string]string    `yaml:"headers"`
	Search    SearchSpec           `yaml:"search"`
	Rows      RowSpec              `yaml:"rows"`
	Fields    map[string]FieldSpec `yaml:"fields"`
	Detail    *DetailSpec          `yaml:"detail,omitempty"`
}

// DetailSpec configures optional second-stage enrichment fetched from each item's detail_url/page_url.
type DetailSpec struct {
	ResponseType string               `yaml:"response_type"` // html | json (defaults to search.response_type)
	URLSuffix    string               `yaml:"url_suffix"`    // Optional path suffix appended to detail URL
	MaxItems     int                  `yaml:"max_items"`     // Max top items to enrich (default 5)
	Fields       map[string]FieldSpec `yaml:"fields"`
}

type RateLimitSpec struct {
	Delay      time.Duration `yaml:"delay"`
	Timeout    time.Duration `yaml:"timeout"`     // Per-attempt HTTP timeout (default 12s)
	MaxRetries *int          `yaml:"max_retries"` // nil -> default 2; 0 -> disable retries
}

type SearchSpec struct {
	Method       string            `yaml:"method"`    // GET | POST
	BodyType     string            `yaml:"body_type"` // form | json (POST only, default form)
	Path         string            `yaml:"path"`      // Relative path supporting {{.Query}} / {{.Platform}}
	Params       map[string]string `yaml:"params"`
	ResponseType string            `yaml:"response_type"` // html | json
}

type RowSpec struct {
	Selector string `yaml:"selector"` // HTML CSS selector or comma-separated selector group
	Path     string `yaml:"path"`     // JSON dot path (empty means root JSON is already an array)
	Limit    int    `yaml:"limit"`
}

type FieldSpec struct {
	Selector  string       `yaml:"selector"`  // HTML CSS selector group (empty uses the row node itself)
	Remove    string       `yaml:"remove"`    // HTML child selector group to skip when extracting text
	Attribute string       `yaml:"attribute"` // HTML attribute name (empty extracts normalized text)
	Multiple  bool         `yaml:"multiple"`  // HTML: collect all matching descendants instead of first
	Path      string       `yaml:"path"`      // JSON dot path (supports indices & '*' array wildcard)
	Default   string       `yaml:"default"`   // Static fallback value when extraction produces nothing
	Optional  bool         `yaml:"optional"`
	Filters   []FilterSpec `yaml:"filters"`
}

type FilterSpec struct {
	Name string   `yaml:"name"`
	Args []string `yaml:"args"`
}

// FeedSource defines a remote or local static JSON / JSON.GZ index subscription.
type FeedSource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	CacheTTL string `json:"cache_ttl,omitempty"` // e.g. "6h", "30m", "0s"; default 6h
}

// Item is the normalized output converged from both live YAML rules and static JSON feeds.
type Item struct {
	SourceID    string            `json:"source_id"`
	Sources     []string          `json:"sources,omitempty"`
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Version     string            `json:"version,omitempty"`
	Platforms   []string          `json:"platforms,omitempty"`
	Arch        []string          `json:"arch,omitempty"`
	SizeRaw     string            `json:"size_raw,omitempty"`
	SizeBytes   int64             `json:"size_bytes,omitempty"`
	PublishedAt *time.Time        `json:"published_at,omitempty"`
	PageURL     string            `json:"page_url,omitempty"`
	DetailURL   string            `json:"-"`
	URIs        []string          `json:"uris,omitempty"`
	SHA256      string            `json:"sha256,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Score       int               `json:"score,omitempty"`
	Stale       bool              `json:"stale,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
}

type SearchQuery struct {
	Query    string
	Platform string
}
