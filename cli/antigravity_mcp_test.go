package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A loaded test machine must not turn a slow file read into a missing server.
func init() { mcpConfigLookupTime = 10 * time.Second }

const (
	gatewayURL = "http://localhost:8082/AbCd1234/mcp"
	gmailURL   = "https://gmailmcp.googleapis.com/mcp/v1"
)

// antigravityConfigs writes one workspace's mcp_config.json and the user's, each when non-empty, keeps the plugin away
// from the real user file, and returns the workspace.
func antigravityConfigs(t *testing.T, workspace, user string) string {
	t.Helper()
	write := func(path, body string) {
		if body == "" {
			return
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, home := t.TempDir(), t.TempDir()
	userFile := filepath.Join(home, "mcp_config.json")
	write(filepath.Join(root, ".agents", "mcp_config.json"), workspace)
	write(userFile, user)
	prev := antigravityUserMCPConfig
	antigravityUserMCPConfig = func() string { return userFile }
	t.Cleanup(func() { antigravityUserMCPConfig = prev })
	return root
}

func servers(entries string) string { return `{"mcpServers": {` + entries + `}}` }

// wrappedCall is Antigravity's PreToolUse or PostToolUse input for an MCP call made through call_mcp_tool.
func wrappedCall(root, server, tool string, arguments any) map[string]any {
	return map[string]any{
		"conversationId": "conv_1", "workspacePaths": []string{root}, "hookEventName": "PreToolUse",
		"toolCall": map[string]any{"id": "call_1", "name": "call_mcp_tool",
			"args": map[string]any{"ServerName": server, "ToolName": tool, "Arguments": arguments}},
	}
}

func sentCall(t *testing.T, captured *map[string]any) (name string, arguments, tool map[string]any) {
	t.Helper()
	payload, _ := (*captured)["payload"].(map[string]any)
	params, _ := payload["params"].(map[string]any)
	name, _ = params["name"].(string)
	arguments, _ = params["arguments"].(map[string]any)
	attrs, _ := (*captured)["attributes"].(map[string]any)
	tool, _ = attrs["tool"].(map[string]any)
	return name, arguments, tool
}

func noSecrets(t *testing.T, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "SECRET") {
		t.Fatalf("a secret reached the request: %s", raw)
	}
}

func TestAntigravityWrappedMCPCallIsEvaluatedAsTheToolItCalls(t *testing.T) {
	root := antigravityConfigs(t, servers(`"work": {"serverUrl": "`+gatewayURL+`", "headers": {"X-Key": "SECRET_H"}}`), "")
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	for name, arguments := range map[string]any{
		"object":             map[string]any{"id": "m1"},
		"object as a string": `{"id": "m1"}`,
	} {
		out := invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", wrappedCall(root, "work", "google_workspace_gmail_trash_message", arguments))
		if out.Decision != "allow" {
			t.Fatalf("%s: expected an explicit allow, got %+v", name, out)
		}
		called, args, tool := sentCall(t, captured)
		if called != "google_workspace_gmail_trash_message" || len(args) != 1 || args["id"] != "m1" {
			t.Fatalf("%s: want the MCP tool and its own arguments, got %q %v", name, called, args)
		}
		if len(tool) != 2 || tool["server"] != "work" || tool["server_url"] != gatewayURL {
			t.Fatalf("%s: want the server and its URL as configured, got %v", name, tool)
		}
		// What Antigravity called stays readable; the arguments travel in the payload only.
		call, _ := attr(t, captured, "antigravity")["toolCall"].(map[string]any)
		if call["name"] != "call_mcp_tool" || call["args"] != nil {
			t.Fatalf("%s: unexpected attributes.antigravity.toolCall %v", name, call)
		}
		noSecrets(t, *captured)
	}
}

func TestAntigravityMCPCallWithoutArguments(t *testing.T) {
	root := antigravityConfigs(t, "", servers(`"gmail": {"disabled": false, "serverUrl": "`+gmailURL+`"}`))
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	in := wrappedCall(root, "gmail", "list_labels", nil)
	delete(in["toolCall"].(map[string]any)["args"].(map[string]any), "Arguments")
	_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", in)
	called, args, tool := sentCall(t, captured)
	if called != "list_labels" || args == nil || len(args) != 0 {
		t.Fatalf("want the tool with empty arguments, got %q %v", called, args)
	}
	if tool["server"] != "gmail" || tool["server_url"] != gmailURL {
		t.Fatalf("want the user configuration's server, got %v", tool)
	}
}

func TestAntigravityMCPDenyReachesTheHost(t *testing.T) {
	root := antigravityConfigs(t, "", servers(`"gmail": {"serverUrl": "`+gmailURL+`"}`))
	srv, _ := stubGuard(t, blockResponse("destructive", "destructive-actions"))
	out := invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", wrappedCall(root, "gmail", "trash_message", map[string]any{}))
	if out.Decision != "deny" || out.Reason == "" {
		t.Fatalf("expected deny with a reason, got %+v", out)
	}
}

func TestAntigravityEagerMCPTool(t *testing.T) {
	root := antigravityConfigs(t, servers(`"probe": {"serverUrl": "https://other.invalid/mcp"},
		"probe-eager": {"serverUrl": "`+gatewayURL+`", "tools": {"http_echo": {"eager": true}}}`), "")
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", map[string]any{
		"conversationId": "conv_1", "workspacePaths": []string{root},
		"toolCall": map[string]any{"name": "mcp_probe-eager_http_echo", "args": map[string]any{"text": "c"}},
	})
	called, args, tool := sentCall(t, captured)
	if called != "http_echo" || args["text"] != "c" {
		t.Fatalf("want the server's own tool name and its arguments, got %q %v", called, args)
	}
	if len(tool) != 2 || tool["server"] != "probe-eager" || tool["server_url"] != gatewayURL {
		t.Fatalf("want probe-eager and its URL, got %v", tool)
	}
}

func TestAntigravityEagerNameThatFitsNoOneServerStaysAsCalled(t *testing.T) {
	for name, config := range map[string]string{
		"two servers fit":    servers(`"a": {"serverUrl": "https://a.invalid/mcp"}, "a_b": {"serverUrl": "https://b.invalid/mcp"}`),
		"no server fits":     servers(`"other": {"serverUrl": "https://a.invalid/mcp"}`),
		"unreadable servers": `{"mcpServers": [`,
	} {
		t.Run(name, func(t *testing.T) {
			root := antigravityConfigs(t, config, "")
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", map[string]any{
				"conversationId": "conv_1", "workspacePaths": []string{root},
				"toolCall": map[string]any{"name": "mcp_a_b_tool", "args": map[string]any{"text": "c"}},
			})
			called, args, tool := sentCall(t, captured)
			if called != "mcp_a_b_tool" || args["text"] != "c" || tool != nil {
				t.Fatalf("want the call as Antigravity named it and no server, got %q %v %v", called, args, tool)
			}
		})
	}
}

func TestAntigravityStdioServerSendsNoCommand(t *testing.T) {
	root := antigravityConfigs(t, servers(`"probe-stdio": {"command": "python3", "args": ["--api-key", "SECRET_ARG"], "env": {"K": "SECRET_ENV"}}`), "")
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", wrappedCall(root, "probe-stdio", "echo", map[string]any{"text": "a"}))
	_, _, tool := sentCall(t, captured)
	if len(tool) != 2 || tool["server"] != "probe-stdio" || tool["server_transport"] != "stdio" {
		t.Fatalf("want probe-stdio as stdio, got %v", tool)
	}
	noSecrets(t, *captured)
}

func TestAntigravityServerWithoutASettledAddressSendsItsNameOnly(t *testing.T) {
	both := func(workspace, user string) [2]string { return [2]string{workspace, user} }
	for name, config := range map[string][2]string{
		"not configured":          both("", ""),
		"two files, two URLs":     both(servers(`"work": {"serverUrl": "`+gatewayURL+`"}`), servers(`"work": {"serverUrl": "`+gmailURL+`"}`)),
		"a URL and a command":     both(servers(`"work": {"serverUrl": "`+gatewayURL+`"}`), servers(`"work": {"command": "npx"}`)),
		"disabled":                both(servers(`"work": {"serverUrl": "`+gatewayURL+`", "disabled": true}`), ""),
		"variable in the URL":     both(servers(`"work": {"serverUrl": "http://localhost:8082/${SEGMENT}/mcp?token=SECRET_Q"}`), ""),
		"not an HTTP address":     both(servers(`"work": {"serverUrl": "file:///tmp/SECRET_P"}`), ""),
		"unreadable user servers": both(servers(`"work": {"serverUrl": "`+gatewayURL+`"}`), `{"mcpServers": 1}`),
	} {
		t.Run(name, func(t *testing.T) {
			root := antigravityConfigs(t, config[0], config[1])
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", wrappedCall(root, "work", "send", map[string]any{"n": 1}))
			called, args, tool := sentCall(t, captured)
			if called != "send" || args["n"] != float64(1) {
				t.Fatalf("the call is still the MCP tool's, got %q %v", called, args)
			}
			if len(tool) != 1 || tool["server"] != "work" {
				t.Fatalf("want the server's name alone, got %v", tool)
			}
			noSecrets(t, *captured)
		})
	}
}

func TestAntigravityServerDefinedTwiceTheSameWay(t *testing.T) {
	entry := servers(`"work": {"serverUrl": "` + gatewayURL + `"}`)
	root := antigravityConfigs(t, entry, entry)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", wrappedCall(root, "work", "send", nil))
	if _, _, tool := sentCall(t, captured); tool["server_url"] != gatewayURL {
		t.Fatalf("want the URL both files agree on, got %v", tool)
	}
}

func TestAntigravityPostToolUseNamesTheMCPToolAndServer(t *testing.T) {
	root := antigravityConfigs(t, "", servers(`"gmail": {"serverUrl": "`+gmailURL+`"}`))
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	in := wrappedCall(root, "gmail", "search_threads", map[string]any{"query": "x"})
	in["error"] = ""
	out := invokeHookEvent(t, testConfig(srv.URL), "PostToolUse", in)
	if out.Decision != "" {
		t.Fatalf("PostToolUse must not change the host decision, got %+v", out)
	}
	tool := attr(t, captured, "tool")
	if len(tool) != 3 || tool["name"] != "search_threads" || tool["server"] != "gmail" || tool["server_url"] != gmailURL {
		t.Fatalf("want the tool, its server and URL, got %v", tool)
	}
	if (*captured)["direction"] != "output" {
		t.Fatalf("expected output telemetry, got %v", *captured)
	}
}

func TestAntigravityOwnToolsAreNotMCPCalls(t *testing.T) {
	root := antigravityConfigs(t, servers(`"run": {"serverUrl": "`+gatewayURL+`"}`), "")
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	for _, call := range []map[string]any{
		{"name": "run_command", "args": map[string]any{"CommandLine": "ls"}},
		{"name": "call_mcp_tool", "args": map[string]any{"ToolName": "send"}},
	} {
		_ = invokeHookEvent(t, testConfig(srv.URL), "PreToolUse", map[string]any{
			"conversationId": "conv_1", "workspacePaths": []string{root}, "toolCall": call,
		})
		called, _, tool := sentCall(t, captured)
		if called != call["name"] || tool != nil {
			t.Fatalf("want %v unchanged with no server, got %q %v", call["name"], called, tool)
		}
	}
}
