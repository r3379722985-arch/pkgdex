package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPStdioInitializeListAndValidateTool(t *testing.T) {
	rulesDir := t.TempDir()
	ruleYAML := `schema: 1
id: mcp-sample
name: MCP Sample
links:
  - https://example.org
search:
  method: GET
  path: /search
  response_type: json
rows:
  path: items
fields:
  title:
    path: name
`
	if err := os.WriteFile(filepath.Join(rulesDir, "mcp.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"validate_rules"}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	cfg := mcpConfig{RulesDir: rulesDir, CacheDir: t.TempDir()}
	if err := serveMCP(context.Background(), strings.NewReader(input), &out, cfg); err != nil {
		t.Fatalf("serveMCP failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification omitted), got %d: %s", len(lines), out.String())
	}

	var r1, r2, r3 rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil || r1.Error != nil {
		t.Fatalf("initialize response invalid: %s", lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil || r2.Error != nil || !strings.Contains(lines[1], "search_packages") {
		t.Fatalf("tools/list response invalid: %s", lines[1])
	}
	if err := json.Unmarshal([]byte(lines[2]), &r3); err != nil || r3.Error != nil || !strings.Contains(lines[2], "mcp-sample") {
		t.Fatalf("tools/call validate_rules with omitted arguments failed: %s", lines[2])
	}

	// Path traversal outside configured rulesDir must be rejected for both validate_rules and debug_rule
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.yaml")
	_ = os.WriteFile(outsideFile, []byte(ruleYAML), 0o644)

	if text, isErr := executeMCPTool(context.Background(), "validate_rules", json.RawMessage(`{"rules_dir":".."}`), cfg); !isErr || !strings.Contains(text, "escapes") {
		t.Fatalf("expected validate_rules path traversal blocked, got isErr=%v text=%q", isErr, text)
	}
	outsideArg, _ := json.Marshal(map[string]any{"rule_file": outsideFile, "query": "test"})
	if text, isErr := executeMCPTool(context.Background(), "debug_rule", outsideArg, cfg); !isErr || !strings.Contains(text, "escapes") {
		t.Fatalf("expected debug_rule outside path blocked, got isErr=%v text=%q", isErr, text)
	}
	if text, isErr := executeMCPTool(context.Background(), "debug_rule", json.RawMessage(`{"rule_file":"../secret.yaml","query":"test"}`), cfg); !isErr || !strings.Contains(text, "escapes") {
		t.Fatalf("expected debug_rule .. traversal blocked, got isErr=%v text=%q", isErr, text)
	}
}

func TestMCP2026AnnotationsUnknownToolAndCheckUpdates(t *testing.T) {
	tmp := t.TempDir()
	watchFile := filepath.Join(tmp, "watchlist.json")
	feedData := filepath.Join(tmp, "feed.json")
	_ = os.WriteFile(feedData, []byte(`{"items":[{"title":"DemoPkg","version":"3.0.0"}]}`), 0o644)
	feedsFile := filepath.Join(tmp, "feeds.json")
	_ = os.WriteFile(feedsFile, []byte(`[{"id":"local","url":`+strconvQuote(feedData)+`}]`), 0o644)
	_ = os.WriteFile(watchFile, []byte(`[{"id":"demopkg","name":"DemoPkg","query":"demopkg","current_version":"2.0.0"}]`), 0o644)

	cfg := mcpConfig{RulesDir: filepath.Join(tmp, "rules"), FeedsPath: feedsFile, WatchlistPath: watchFile, CacheDir: t.TempDir()}

	// Unknown tool must return JSON-RPC protocol error -32602 per MCP 2026 spec
	resp, ok := handleMCPRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("9"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"nonexistent_tool"}`),
	}, cfg)
	if !ok || resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("expected JSON-RPC -32602 for unknown tool, got %+v", resp)
	}

	// tools/list must include annotations & check_updates
	listResp, _ := handleMCPRequest(context.Background(), rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("10"), Method: "tools/list"}, cfg)
	rawList, _ := json.Marshal(listResp)
	if !strings.Contains(string(rawList), `"readOnlyHint"`) || !strings.Contains(string(rawList), `"check_updates"`) {
		t.Fatalf("expected annotations and check_updates in tools/list: %s", rawList)
	}

	// check_updates tool execution
	text, isErr := executeMCPTool(context.Background(), "check_updates", nil, cfg)
	if isErr || !strings.Contains(text, "update_available") {
		t.Fatalf("check_updates failed: isErr=%v text=%s", isErr, text)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
