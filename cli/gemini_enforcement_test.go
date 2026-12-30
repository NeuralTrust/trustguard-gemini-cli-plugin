package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// transform_action does not decide: a mask without a payload to apply is a deny.
func TestMaskBlocksWhateverTheTransformAction(t *testing.T) {
	srv, _ := stubGuard(t, EvaluateResponse{Status: "transform"})
	for name, input := range map[string]map[string]any{
		"prompt": {"hook_event_name": "BeforeAgent", "prompt": "my card is 4111"},
		"tool":   {"hook_event_name": "BeforeTool", "tool_name": "write_file", "tool_input": map[string]any{"content": "4111"}},
		"result": {"hook_event_name": "AfterTool", "tool_name": "read_file", "tool_response": map[string]any{"llmContent": "4111"}},
	} {
		for _, action := range []string{"", "ask", "allow", "deny"} {
			cfg := testConfig(srv.URL)
			cfg.TransformAction = action
			if out := invokeHook(t, cfg, input); out.Decision != permissionDeny || out.Reason == "" {
				t.Errorf("%s, %q: want a deny with its reason, got %+v", name, action, out)
			}
		}
	}
}

func TestMissingKeyFollowsTheFailMode(t *testing.T) {
	for mode, want := range map[string]string{"open": "", "closed": permissionDeny} {
		cfg := Config{FailMode: mode, BrokerEndpoint: filepath.Join(t.TempDir(), "broker.sock"), MaxContentBytes: 1024}
		cfg.applyDefaults(hostGeminiCLI)
		for name, input := range map[string]map[string]any{
			"prompt":       {"hook_event_name": "BeforeAgent", "prompt": "hi"},
			"large result": {"hook_event_name": "AfterTool", "tool_name": "read_file", "tool_response": map[string]any{"llmContent": numberedLines(300)}},
		} {
			out := invokeHook(t, cfg, input)
			if out.Decision != want || (want != "" && !strings.Contains(out.Reason, "no API key")) {
				t.Errorf("%s, %s: got %+v", mode, name, out)
			}
		}
	}
}

func TestUnreadableEventFollowsTheFailMode(t *testing.T) {
	for mode, denied := range map[string]bool{"open": false, "closed": true} {
		cfg := testConfig("http://127.0.0.1:1")
		cfg.FailMode = mode
		var out strings.Builder
		err := runHook(strings.NewReader("not json"), &out, func(string) Config { return cfg }, "")
		if strings.Contains(out.String(), `"decision":"deny"`) != denied || (err == nil) != denied || strings.Contains(out.String(), "already made") {
			t.Errorf("%s: got %q, %v", mode, out.String(), err)
		}
	}
}

func TestMCPServerTransport(t *testing.T) {
	for name, tc := range map[string]struct {
		context map[string]any
		want    string
	}{
		"address": {map[string]any{"server_name": "s", "tool_name": "t", "url": "https://user:pass@host.invalid/mcp?key=k#f"}, `{"name":"t","server_url":"https://host.invalid/mcp"}`},
		"stdio":   {map[string]any{"server_name": "s", "tool_name": "t", "command": "npx", "args": []any{"--token", "k"}}, `{"name":"t","server_transport":"stdio"}`},
		"neither": {map[string]any{"server_name": "s", "tool_name": "t"}, `{"name":"t"}`},
	} {
		srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
		invokeHook(t, testConfig(srv.URL), map[string]any{
			"hook_event_name": "AfterTool", "tool_name": "mcp_s_t", "mcp_context": tc.context,
			"tool_response": map[string]any{"llmContent": "ok"},
		})
		if got, _ := json.Marshal(attr(t, captured, "tool")); string(got) != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

// fileGuard blocks the evaluations that carry an attachment when block is set.
func fileGuard(t *testing.T, block bool) (Config, *[]EvaluateRequest) {
	t.Helper()
	seen := &[]EvaluateRequest{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EvaluateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		*seen = append(*seen, req)
		mu.Unlock()
		status := "allow"
		if block && req.Payload["attachments"] != nil {
			status = "block"
		}
		_ = json.NewEncoder(w).Encode(EvaluateResponse{Status: status})
	}))
	t.Cleanup(srv.Close)
	return testConfig(srv.URL), seen
}

func readPDF(data string) map[string]any {
	return map[string]any{
		"hook_event_name": "AfterTool", "tool_name": "read_file", "session_id": "s",
		"tool_input": map[string]any{"file_path": "/Users/ana/private/report.pdf"},
		"tool_response": map[string]any{
			"llmContent":    map[string]any{"inlineData": map[string]any{"mimeType": "application/pdf", "data": data}},
			"returnDisplay": "Read pdf file: report.pdf",
		},
	}
}

func TestAfterToolChecksTheFileItself(t *testing.T) {
	data := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4"))
	cfg, seen := fileGuard(t, true)
	if out := invokeHook(t, cfg, readPDF(data)); out.Decision != permissionDeny {
		t.Fatalf("a blocked file must not reach the model, got %+v", out)
	}
	if len(*seen) != 2 {
		t.Fatalf("want the text and the file evaluated, got %d requests", len(*seen))
	}
	req := (*seen)[1]
	file := req.Payload["attachments"].([]any)[0].(map[string]any)
	if req.Direction != "input" || req.Protocol != "llm" || req.SessionID != "s" ||
		file["filename"] != "report.pdf" || file["content_type"] != "application/pdf" || file["data"] != data {
		t.Fatalf("got %+v", req)
	}
	if raw, _ := json.Marshal(req); strings.Contains(string(raw), "/Users/ana") {
		t.Fatalf("the file's folder must not be sent: %s", raw)
	}

	cfg, _ = fileGuard(t, false)
	if out := invokeHook(t, cfg, readPDF(data)); out.Decision != "" {
		t.Fatalf("a clean file must pass, got %+v", out)
	}
}

// A result with a lot of text, or with none, still has its file checked.
func TestAfterToolChecksTheFileWhateverTheText(t *testing.T) {
	file := map[string]any{"inlineData": map[string]any{"mimeType": "image/png", "data": "AAAA"}}
	for name, parts := range map[string][]any{
		"text over the limit": {map[string]any{"text": numberedLines(300)}, file},
		"no text":             {file},
	} {
		cfg, seen := fileGuard(t, true)
		cfg.MaxContentBytes = 1024
		out := invokeHook(t, cfg, map[string]any{
			"hook_event_name": "AfterTool", "tool_name": "read_many_files", "tool_response": map[string]any{"llmContent": parts},
		})
		last := (*seen)[len(*seen)-1]
		if out.Decision != permissionDeny || last.Payload["attachments"] == nil {
			t.Errorf("%s: got %+v after %d requests", name, out, len(*seen))
		}
	}
}

func TestAfterToolFileOverTheLimitFollowsTheFailMode(t *testing.T) {
	data := base64.StdEncoding.EncodeToString(make([]byte, maxFileBytes+3))
	for mode, want := range map[string]string{"open": "", "closed": permissionDeny} {
		cfg, seen := fileGuard(t, false)
		cfg.FailMode = mode
		if out := invokeHook(t, cfg, readPDF(data)); out.Decision != want || len(*seen) != 1 {
			t.Errorf("%s: got %+v after %d requests", mode, out, len(*seen))
		}
	}
}

func TestToolResponseFiles(t *testing.T) {
	part := func(mime string) string { return `{"inlineData":{"mimeType":"` + mime + `","data":"AAAA"}}` }
	for name, tc := range map[string]struct{ content, want string }{
		"text":               {`"hello"`, ""},
		"text parts":         {`[{"text":"a"}]`, ""},
		"video and audio":    {`[` + part("video/mp4") + `,` + part("audio/wav") + `]`, ""},
		"image after a text": {`[{"text":"a"},` + part("image/png") + `]`, "a.dat"},
		"two images":         {`[` + part("image/png") + `,` + part("image/jpeg") + `]`, "file-1.png file-2.jpeg"},
	} {
		in := hookInput{ToolInput: json.RawMessage(`{"file_path":"/x/a.dat"}`), ToolResponse: json.RawMessage(`{"llmContent":` + tc.content + `}`)}
		var names []string
		for _, f := range toolResponseFiles(in) {
			names = append(names, f.name)
		}
		if got := strings.Join(names, " "); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
