package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/andybalholm/cascadia"
	"golang.org/x/net/html"
)

type FilterTrace struct {
	Filter string `json:"filter"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type FieldTrace struct {
	Name        string        `json:"name"`
	Raw         []string      `json:"raw"`
	Final       []string      `json:"final"`
	UsedDefault bool          `json:"used_default,omitempty"`
	Skipped     bool          `json:"skipped,omitempty"`
	Steps       []FilterTrace `json:"steps,omitempty"`
}

type RowTrace struct {
	Index      int          `json:"index"`
	SkipReason string       `json:"skip_reason,omitempty"`
	Fields     []FieldTrace `json:"fields"`
}

type DebugReport struct {
	RuleID      string     `json:"rule_id"`
	FinalURL    string     `json:"final_url"`
	StatusCode  int        `json:"status_code"`
	ContentType string     `json:"content_type"`
	BodyBytes   int        `json:"body_bytes"`
	TotalRows   int        `json:"total_rows"`
	MatchedRows int        `json:"matched_rows"`
	Warnings    []string   `json:"warnings,omitempty"`
	Rows        []RowTrace `json:"rows"`
}

func (e *Engine) ExecuteDebug(ctx context.Context, rule *CompiledRule, q SearchQuery, maxRows int) (*DebugReport, error) {
	if maxRows <= 0 {
		maxRows = 3
	}
	res, err := e.fetchWithFallback(ctx, rule, q)
	if err != nil {
		return nil, err
	}

	report := &DebugReport{
		RuleID:      rule.Raw.ID,
		FinalURL:    res.FinalURL.String(),
		StatusCode:  res.StatusCode,
		ContentType: res.ContentType,
		BodyBytes:   len(res.Body),
		Warnings:    append(e.InitWarnings(), res.Warnings...),
	}
	fctx := FilterContext{BaseURL: res.FinalURL, Now: time.Now().UTC()}

	switch rule.Raw.Search.ResponseType {
	case "html":
		err = traceHTML(res.Body, rule, fctx, maxRows, report)
	case "json":
		err = traceJSON(res.Body, rule, fctx, maxRows, report)
	default:
		err = fmt.Errorf("unsupported response_type: %q", rule.Raw.Search.ResponseType)
	}
	return report, err
}

func traceHTML(body []byte, rule *CompiledRule, fctx FilterContext, maxRows int, report *DebugReport) error {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return err
	}
	rows := cascadia.QueryAll(doc, rule.RowSelector)
	report.TotalRows = len(rows)
	if rule.Raw.Rows.Limit > 0 && len(rows) > rule.Raw.Rows.Limit {
		rows = rows[:rule.Raw.Rows.Limit]
	}
	report.MatchedRows = len(rows)
	if len(rows) > maxRows {
		rows = rows[:maxRows]
	}

	for i, row := range rows {
		rt, err := traceRow(i, rule, fctx, func(_ string, cf CompiledField) []string {
			return extractHTMLRawValues(row, cf)
		})
		if err != nil {
			return err
		}
		report.Rows = append(report.Rows, rt)
	}
	return nil
}

func traceJSON(body []byte, rule *CompiledRule, fctx FilterContext, maxRows int, report *DebugReport) error {
	dec := json.NewDecoder(skipUTF8BOM(bytes.NewReader(body)))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return err
	}
	arr, err := resolveJSONRows(root, rule.Raw.Rows.Path)
	if err != nil {
		return err
	}
	if len(arr) == 0 {
		return nil
	}
	report.TotalRows = len(arr)
	if rule.Raw.Rows.Limit > 0 && len(arr) > rule.Raw.Rows.Limit {
		arr = arr[:rule.Raw.Rows.Limit]
	}
	report.MatchedRows = len(arr)
	if len(arr) > maxRows {
		arr = arr[:maxRows]
	}

	var ignoredFields map[string]int
	for i, row := range arr {
		rt, err := traceRow(i, rule, fctx, func(name string, cf CompiledField) []string {
			raws, ignored := extractJSONRawValuesTrack(row, cf.Spec.Path)
			if ignored {
				if ignoredFields == nil {
					ignoredFields = make(map[string]int)
				}
				ignoredFields[name]++
			}
			return raws
		})
		if err != nil {
			return err
		}
		report.Rows = append(report.Rows, rt)
	}
	report.Warnings = append(report.Warnings, buildNestedFieldWarnings(ignoredFields, "row")...)
	return nil
}

func traceRow(idx int, rule *CompiledRule, fctx FilterContext, getRaw func(string, CompiledField) []string) (RowTrace, error) {
	rt := RowTrace{Index: idx}
	for _, name := range rule.FieldOrder {
		cf := rule.Fields[name]
		ft, err := traceFieldValues(name, getRaw(name, cf), cf, fctx)
		if err != nil {
			return rt, err
		}
		if ft.Skipped && rt.SkipReason == "" {
			rt.SkipReason = fmt.Sprintf("required field %q is empty", name)
		}
		rt.Fields = append(rt.Fields, ft)
	}
	return rt, nil
}

func traceFieldValues(name string, raws []string, cf CompiledField, fctx FilterContext) (FieldTrace, error) {
	ft := FieldTrace{Name: name, Raw: raws}
	for _, raw := range raws {
		cur := raw
		for _, flt := range cf.Filters {
			next, err := ApplyCompiledFilters(cur, []CompiledFilter{flt}, fctx)
			if err != nil {
				return ft, fmt.Errorf("field %q filter %q: %w", name, flt.Name, err)
			}
			ft.Steps = append(ft.Steps, FilterTrace{Filter: flt.Name, Before: cur, After: next})
			cur = next
		}
		if cur != "" {
			ft.Final = append(ft.Final, cur)
		}
	}
	if len(ft.Final) == 0 && cf.Spec.Default != "" {
		ft.Final = []string{cf.Spec.Default}
		ft.UsedDefault = true
	}
	if len(ft.Final) == 0 && (!cf.Spec.Optional || name == "title") {
		ft.Skipped = true
	}
	return ft, nil
}
