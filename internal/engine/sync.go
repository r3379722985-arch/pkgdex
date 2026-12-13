package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const maxRuleSyncBytes = 1 << 20 // 1 MiB per rule/manifest file

type RuleManifestEntry struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type SyncResult struct {
	Saved   []string
	Skipped []string
}

// SyncRules downloads a single YAML rule or JSON rule manifest from sourceURL,
// validates every rule via LoadRule, and writes into rulesDir (updating existing rule IDs in-place).
func (e *Engine) SyncRules(ctx context.Context, sourceURL, rulesDir string) (SyncResult, error) {
	if !isHTTPURL(sourceURL) {
		return SyncResult{}, fmt.Errorf("sync url must use http or https: %q", sourceURL)
	}
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		return SyncResult{}, err
	}

	data, err := e.fetchSyncBytes(ctx, sourceURL)
	if err != nil {
		return SyncResult{}, err
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return SyncResult{}, errors.New("sync response is empty")
	}

	idToFile, fileToID := indexExistingRuleIDs(rulesDir)

	if trimmed[0] == '[' || trimmed[0] == '{' {
		entries, err := parseRuleManifest(trimmed)
		if err != nil {
			return SyncResult{}, err
		}
		var res SyncResult
		for _, entry := range entries {
			if !isHTTPURL(entry.URL) {
				res.Skipped = append(res.Skipped, fmt.Sprintf("%s (invalid url)", entry.Name))
				continue
			}
			ruleData, err := e.fetchSyncBytes(ctx, entry.URL)
			if err != nil {
				res.Skipped = append(res.Skipped, fmt.Sprintf("%s (%v)", entry.Name, err))
				continue
			}
			savedName, err := validateAndSaveRule(ruleData, entry.Name, rulesDir, idToFile, fileToID)
			if err != nil {
				res.Skipped = append(res.Skipped, fmt.Sprintf("%s (%v)", entry.Name, err))
				continue
			}
			res.Saved = append(res.Saved, savedName)
		}
		if len(res.Saved) == 0 {
			return res, errors.New("no valid rules were synced from manifest")
		}
		return res, nil
	}

	savedName, err := validateAndSaveRule(data, "", rulesDir, idToFile, fileToID)
	if err != nil {
		return SyncResult{}, err
	}
	return SyncResult{Saved: []string{savedName}}, nil
}

func (e *Engine) fetchSyncBytes(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	res, err := e.doFetchBody(req, nil, maxRuleSyncBytes)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

func indexExistingRuleIDs(rulesDir string) (map[string]string, map[string]string) {
	idToFile := make(map[string]string)
	fileToID := make(map[string]string)
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return idToFile, fileToID
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		if cr, err := LoadRuleFile(filepath.Join(rulesDir, entry.Name())); err == nil {
			idToFile[cr.Raw.ID] = entry.Name()
			fileToID[strings.ToLower(entry.Name())] = cr.Raw.ID
		}
	}
	return idToFile, fileToID
}

func parseRuleManifest(data []byte) ([]RuleManifestEntry, error) {
	if data[0] == '[' {
		var list []RuleManifestEntry
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("decode rule manifest array: %w", err)
		}
		if len(list) == 0 {
			return nil, errors.New("rule manifest is empty")
		}
		return list, nil
	}
	var obj struct {
		Rules []RuleManifestEntry `json:"rules"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("decode rule manifest object: %w", err)
	}
	if len(obj.Rules) == 0 {
		return nil, errors.New("rule manifest contains no rules")
	}
	return obj.Rules, nil
}

func ensureYAMLExt(name string) string {
	if !strings.HasSuffix(strings.ToLower(name), ".yaml") && !strings.HasSuffix(strings.ToLower(name), ".yml") {
		return name + ".yaml"
	}
	return name
}

func validateAndSaveRule(data []byte, suggestedName, rulesDir string, idToFile, fileToID map[string]string) (string, error) {
	cr, err := LoadRule(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	// Reuse existing filename for the same rule ID to prevent duplicate-ID collisions.
	name := idToFile[cr.Raw.ID]
	if name == "" {
		if cand := sanitizeRuleFilename(suggestedName); cand != "" {
			cand = ensureYAMLExt(cand)
			if owner := fileToID[strings.ToLower(cand)]; owner == "" || owner == cr.Raw.ID {
				name = cand
			}
		}
	}
	if name == "" {
		cand := sanitizeRuleFilename(cr.Raw.ID)
		if cand == "" {
			cand = "rule"
		}
		cand = ensureYAMLExt(cand)
		if owner := fileToID[strings.ToLower(cand)]; owner != "" && owner != cr.Raw.ID {
			return "", fmt.Errorf("target filename %q already belongs to rule %q", cand, owner)
		}
		name = cand
	}
	name = ensureYAMLExt(name)
	if err := writeFileAtomic(filepath.Join(rulesDir, name), data); err != nil {
		return "", err
	}
	idToFile[cr.Raw.ID] = name
	fileToID[strings.ToLower(name)] = cr.Raw.ID
	return name, nil
}

func isWindowsReservedStem(name string) bool {
	stem := name
	if idx := strings.IndexByte(stem, '.'); idx >= 0 {
		stem = stem[:idx]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

func sanitizeRuleFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	base := filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
	if base == "." || base == ".." || base == "/" {
		return ""
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	cleaned := strings.Trim(b.String(), ".")
	if cleaned == "" {
		return ""
	}
	if isWindowsReservedStem(cleaned) {
		cleaned = "rule_" + cleaned
	}
	return cleaned
}

// SaveRuleContent validates raw YAML rule content, checks for duplicate rule IDs in rulesDir,
// and atomically writes the file, returning the normalized filename and compiled rule.
func SaveRuleContent(rulesDir, filename string, data []byte) (string, *CompiledRule, error) {
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		return "", nil, err
	}
	cr, err := LoadRule(bytes.NewReader(data))
	if err != nil {
		return "", nil, err
	}
	safeName := sanitizeRuleFilename(filename)
	if safeName == "" {
		safeName = sanitizeRuleFilename(cr.Raw.ID)
		if safeName == "" {
			safeName = "rule"
		}
	}
	safeName = ensureYAMLExt(safeName)

	idToFile, fileToID := indexExistingRuleIDs(rulesDir)
	if prev, ok := idToFile[cr.Raw.ID]; ok && !strings.EqualFold(prev, safeName) {
		return "", nil, fmt.Errorf("duplicate rule id %q already defined in %s", cr.Raw.ID, prev)
	}
	if owner := fileToID[strings.ToLower(safeName)]; owner != "" && owner != cr.Raw.ID {
		return "", nil, fmt.Errorf("target filename %q already belongs to rule %q", safeName, owner)
	}

	target := filepath.Join(rulesDir, safeName)
	if err := writeFileAtomic(target, data); err != nil {
		return "", nil, err
	}
	return safeName, cr, nil
}
