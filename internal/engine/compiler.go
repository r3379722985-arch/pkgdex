package engine

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/andybalholm/cascadia"
	"gopkg.in/yaml.v3"
)

const defaultDetailMaxItems = 5

// CompiledRule is an immutable, pre-validated and pre-compiled rule instance.
type CompiledRule struct {
	Raw         Rule
	Method      string
	BodyType    string
	RowSelector cascadia.Matcher
	FieldOrder  []string
	Fields      map[string]CompiledField
	Detail      *CompiledDetail
}

type CompiledDetail struct {
	ResponseType string
	URLSuffix    string
	MaxItems     int
	FieldOrder   []string
	Fields       map[string]CompiledField
}

type CompiledField struct {
	Spec           FieldSpec
	Selector       cascadia.Matcher
	RemoveSelector cascadia.Matcher
	Filters        []CompiledFilter
}

func LoadRule(r io.Reader) (*CompiledRule, error) {
	var raw Rule
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	return CompileRule(raw)
}

func LoadRuleFile(path string) (*CompiledRule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cr, err := LoadRule(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cr, nil
}

// LoadRulesDir loads all .yaml/.yml rules in dir. When mustExist is true, a missing dir returns an error.
func LoadRulesDir(dir string, mustExist bool) ([]*CompiledRule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !mustExist {
			return nil, nil
		}
		return nil, err
	}
	seenID := make(map[string]string)
	var rules []*CompiledRule
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		full := filepath.Join(dir, entry.Name())
		cr, err := LoadRuleFile(full)
		if err != nil {
			return nil, err
		}
		if prev, dup := seenID[cr.Raw.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %q in %s and %s", cr.Raw.ID, prev, full)
		}
		seenID[cr.Raw.ID] = full
		rules = append(rules, cr)
	}
	return rules, nil
}

func CompileRule(raw Rule) (*CompiledRule, error) {
	if raw.Schema != 1 {
		return nil, fmt.Errorf("unsupported schema version: %d (expected 1)", raw.Schema)
	}
	raw.ID = strings.TrimSpace(raw.ID)
	if raw.ID == "" {
		return nil, errors.New("rule id is required")
	}
	if len(raw.Links) == 0 {
		return nil, errors.New("at least one link is required")
	}
	if raw.RateLimit.Delay < 0 || raw.RateLimit.Timeout < 0 {
		return nil, errors.New("rate_limit delay and timeout must be non-negative")
	}
	if raw.RateLimit.MaxRetries != nil && *raw.RateLimit.MaxRetries < 0 {
		return nil, errors.New("rate_limit.max_retries must be non-negative")
	}
	if raw.Rows.Limit < 0 {
		return nil, errors.New("rows.limit must be non-negative")
	}

	cleanLinks := make([]string, 0, len(raw.Links))
	for _, link := range raw.Links {
		l := strings.TrimSpace(link)
		u, err := url.Parse(l)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid link %q: must be http/https with host", link)
		}
		cleanLinks = append(cleanLinks, l)
	}
	raw.Links = cleanLinks

	for k := range raw.Headers {
		if strings.TrimSpace(k) == "" {
			return nil, errors.New("headers cannot contain an empty key")
		}
	}

	method := strings.ToUpper(strings.TrimSpace(raw.Search.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return nil, fmt.Errorf("unsupported search.method: %q", raw.Search.Method)
	}

	bodyType := strings.ToLower(strings.TrimSpace(raw.Search.BodyType))
	if bodyType == "" {
		bodyType = "form"
	}
	if bodyType != "form" && bodyType != "json" {
		return nil, fmt.Errorf("unsupported search.body_type: %q", raw.Search.BodyType)
	}

	p := strings.TrimSpace(raw.Search.Path)
	if p == "" {
		p = "/"
	} else {
		if err := validateRelativePath(p, "search.path"); err != nil {
			return nil, err
		}
	}
	raw.Search.Path = p

	cr := &CompiledRule{
		Raw:      raw,
		Method:   method,
		BodyType: bodyType,
	}

	switch raw.Search.ResponseType {
	case "html":
		if strings.TrimSpace(raw.Rows.Selector) == "" {
			return nil, errors.New("rows.selector is required for html response")
		}
		sel, err := cascadia.ParseGroup(raw.Rows.Selector)
		if err != nil {
			return nil, fmt.Errorf("compile rows.selector: %w", err)
		}
		cr.RowSelector = sel
	case "json":
		// rows.path may be empty when root JSON is an array
	default:
		return nil, fmt.Errorf("unsupported response_type: %q", raw.Search.ResponseType)
	}

	if _, hasTitle := raw.Fields["title"]; !hasTitle {
		return nil, errors.New("fields.title is required")
	}

	order, fields, err := compileFieldsMap(raw.Fields, raw.Search.ResponseType, "")
	if err != nil {
		return nil, err
	}
	cr.FieldOrder = order
	cr.Fields = fields

	if raw.Detail != nil {
		cd, err := compileDetail(raw.Detail, raw.Search.ResponseType)
		if err != nil {
			return nil, err
		}
		cr.Detail = cd
	}

	return cr, nil
}

func validateRelativePath(p, label string) error {
	if strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return fmt.Errorf("invalid %s %q: protocol-relative or backslash paths are forbidden", label, p)
	}
	probePath := strings.NewReplacer("{{.Query}}", "q", "{{.Platform}}", "p").Replace(p)
	pu, err := url.Parse(probePath)
	if err != nil || pu.IsAbs() || pu.Host != "" || pu.Fragment != "" {
		return fmt.Errorf("invalid %s %q: must be a relative path", label, p)
	}
	return nil
}

func compileFieldsMap(specs map[string]FieldSpec, responseType, prefix string) ([]string, map[string]CompiledField, error) {
	order := make([]string, 0, len(specs))
	for name := range specs {
		order = append(order, name)
	}
	sort.Strings(order)

	compiled := make(map[string]CompiledField, len(specs))
	for _, name := range order {
		spec := specs[name]
		cf := CompiledField{Spec: spec}
		if responseType == "html" {
			if spec.Selector != "" {
				sel, err := cascadia.ParseGroup(spec.Selector)
				if err != nil {
					return nil, nil, fmt.Errorf("%sfield %q selector: %w", prefix, name, err)
				}
				cf.Selector = sel
			}
			if spec.Remove != "" {
				rsel, err := cascadia.ParseGroup(spec.Remove)
				if err != nil {
					return nil, nil, fmt.Errorf("%sfield %q remove selector: %w", prefix, name, err)
				}
				cf.RemoveSelector = rsel
			}
		} else if responseType == "json" {
			if strings.TrimSpace(spec.Path) == "" && strings.TrimSpace(spec.Default) == "" {
				return nil, nil, fmt.Errorf("%sfield %q: json rule field requires path or default", prefix, name)
			}
		}
		for _, fspec := range spec.Filters {
			f, err := CompileFilter(fspec)
			if err != nil {
				return nil, nil, fmt.Errorf("%sfield %q: %w", prefix, name, err)
			}
			cf.Filters = append(cf.Filters, f)
		}
		compiled[name] = cf
	}
	return order, compiled, nil
}

func compileDetail(spec *DetailSpec, fallbackType string) (*CompiledDetail, error) {
	if len(spec.Fields) == 0 {
		return nil, errors.New("detail.fields is required when detail block is present")
	}
	if spec.MaxItems < 0 {
		return nil, errors.New("detail.max_items must be non-negative")
	}
	maxItems := spec.MaxItems
	if maxItems == 0 {
		maxItems = defaultDetailMaxItems
	}
	rt := strings.ToLower(strings.TrimSpace(spec.ResponseType))
	if rt == "" {
		rt = fallbackType
	}
	if rt != "html" && rt != "json" {
		return nil, fmt.Errorf("unsupported detail.response_type: %q", spec.ResponseType)
	}
	suffix := strings.TrimSpace(spec.URLSuffix)
	if suffix != "" {
		if err := validateRelativePath(suffix, "detail.url_suffix"); err != nil {
			return nil, err
		}
	}

	order, fields, err := compileFieldsMap(spec.Fields, rt, "detail.")
	if err != nil {
		return nil, err
	}
	return &CompiledDetail{
		ResponseType: rt,
		URLSuffix:    suffix,
		MaxItems:     maxItems,
		FieldOrder:   order,
		Fields:       fields,
	}, nil
}
