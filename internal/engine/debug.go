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
		rt := RowTrace{Index: i}
		for _, name := range rule.FieldOrder {
			cf := rule.Fields[name]
			var nodes []*html.Node
			if cf.Selector == nil {
				nodes = []*html.Node{row}
			} else if cf.Spec.Multiple {
				nodes = cascadia.QueryAll(row, cf.Selector)
			} else if n := cascadia.Query(row, cf.Selector); n != nil {
				nodes = []*html.Node{n}
			}

			var raws []string
			for _, n := range nodes {
				if cf.Spec.Attribute != "" {
					raws = append(raws, extractNodeAttr(n, cf.Spec.Attribute))
				} else {
					raws = append(raws, extractNodeText(n, cf.RemoveSelector))
				}
			}
			ft, err := traceFieldValues(name, raws, cf, fctx)
			if err != nil {
				return err
			}
			if ft.Skipped && rt.SkipReason == "" {
				rt.SkipReason = fmt.Sprintf("required field %q is empty", name)
			}
			rt.Fields = append(rt.Fields, ft)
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
		rt := RowTrace{Index: i}
		for _, name := range rule.FieldOrder {
			cf := rule.Fields[name]
			var raws []string
			if cf.Spec.Path != "" {
				fieldIgnored := false
				for _, valNode := range lookupJSONPathAll(row, cf.Spec.Path) {
					vals, ignored := stringifyJSONValueTrack(valNode)
					if ignored {
						fieldIgnored = true
					}
					raws = append(raws, vals...)
				}
				if fieldIgnored {
					if ignoredFields == nil {
						ignoredFields = make(map[string]int)
					}
					ignoredFields[name]++
				}
			}
			ft, err := traceFieldValues(name, raws, cf, fctx)
			if err != nil {
				return err
			}
			if ft.Skipped && rt.SkipReason == "" {
				rt.SkipReason = fmt.Sprintf("required field %q is empty", name)
			}
			rt.Fields = append(rt.Fields, ft)
		}
		report.Rows = append(report.Rows, rt)
	}
	report.Warnings = append(report.Warnings, buildNestedFieldWarnings(ignoredFields, "row")...)
	return nil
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
