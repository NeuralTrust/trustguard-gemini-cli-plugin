package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The PostToolUse events of Antigravity 2.42.0, as captured, with other ids,
// paths, prompt and model. A failed tool fills error and leaves result empty; a command
// that exits with a code other than 0 has no error, only the first line of result.
const (
	capturedFailedEdit = `{"artifactDirectoryPath":"/home/dev/.gemini/antigravity/brain/conv_1","conversationId":"conv_1","cwd":"/work","error":"target content not found in the file; the Target must exactly match existing file text, including whitespace","hookEventName":"PostToolUse","lastUserInput":"edit a.txt","modelName":"gemini-2.5-pro","result":"","rootConversationId":"conv_1","stepIdx":14,"toolCall":{"args":{"Path":"/work/a.txt","Replacement":"b","Target":"a"},"id":"call_14","name":"edit_file"},"transcriptPath":"/missing.jsonl","workspacePaths":["/work"]}`

	capturedFailedCommand = `{"artifactDirectoryPath":"/home/dev/.gemini/antigravity/brain/conv_1","conversationId":"conv_1","cwd":"/work","error":"","hookEventName":"PostToolUse","lastUserInput":"run false","modelName":"gemini-2.5-pro","result":"Command exited with code 1.\n\nThere were sandbox errors that may or may not be related to the failure. If you think the failure is because of running in the sandbox, you can run the command again with ` + "`BypassSandbox`" + ` set to true to request explicit user permission.\n\nNo output from the command.","rootConversationId":"conv_1","stepIdx":16,"toolCall":{"args":{"CommandLine":"false","WaitMsBeforeAsync":5000,"toolSummary":"Run false command"},"id":"call_16","name":"run_command"},"transcriptPath":"/missing.jsonl","workspacePaths":["/work"]}`

	capturedCommand = `{"artifactDirectoryPath":"/home/dev/.gemini/antigravity/brain/conv_1","conversationId":"conv_1","cwd":"/work","error":"","hookEventName":"PostToolUse","lastUserInput":"run echo","modelName":"gemini-2.5-pro","result":"Command exited with code 0.\n\nCommand output:\nmarker\r\n","rootConversationId":"conv_1","stepIdx":2,"toolCall":{"args":{"CommandLine":"echo marker"},"id":"call_2","name":"run_command"},"transcriptPath":"/missing.jsonl","workspacePaths":["/work"]}`
)

func capturedEvent(t *testing.T, raw string) map[string]any {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		t.Fatal(err)
	}
	return event
}

// isError is what result.isError holds in the request: nil when it is not sent.
func isError(t *testing.T, payload any) any {
	t.Helper()
	body, _ := payload.(map[string]any)
	result, ok := body["result"].(map[string]any)
	if !ok {
		t.Fatalf("expected a tool result, got %v", payload)
	}
	return result["isError"]
}

// TrustGuard joins a result with its call by session, conversationId and stepIdx,
// and reads that it failed from isError.
func TestAntigravityResultReachesTrustGuard(t *testing.T) {
	for name, tc := range map[string]struct {
		raw, text, tool string
		step            float64
		isError         any
	}{
		"failed tool":    {capturedFailedEdit, "target content not found in the file; the Target must exactly match existing file text, including whitespace", "edit_file", 14, true},
		"failed command": {capturedFailedCommand, capturedEvent(t, capturedFailedCommand)["result"].(string), "run_command", 16, true},
		"command":        {capturedCommand, "Command exited with code 0.\n\nCommand output:\nmarker\r\n", "run_command", 2, nil},
		"read of a log":  {strings.ReplaceAll(capturedFailedCommand, "run_command", "view_file"), capturedEvent(t, capturedFailedCommand)["result"].(string), "view_file", 16, nil},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			invokeHookEvent(t, antigravityConfig(srv.URL), "PostToolUse", capturedEvent(t, tc.raw))
			if got := evaluatedText(t, captured); got != tc.text {
				t.Fatalf("evaluated %q, want %q", got, tc.text)
			}
			if got := isError(t, (*captured)["payload"]); got != tc.isError {
				t.Fatalf("isError = %v, want %v", got, tc.isError)
			}
			if (*captured)["direction"] != "output" || (*captured)["protocol"] != "mcp" || (*captured)["session_id"] != "conv_1" {
				t.Fatalf("expected an mcp output evaluation of the session, got %v", *captured)
			}
			event := attr(t, captured, "antigravity")
			call, _ := event["toolCall"].(map[string]any)
			if event["conversationId"] != "conv_1" || event["stepIdx"] != tc.step || call["name"] != tc.tool {
				t.Fatalf("the result lost what joins it with its call, got %v", event)
			}
		})
	}
}

func TestToolFailed(t *testing.T) {
	for name, tc := range map[string]struct {
		event string
		want  bool
	}{
		"error":                         {`{"error":"boom","result":""}`, true},
		"blank error":                   {`{"error":" \n","result":"ok"}`, false},
		"error without result":          {`{"error":"permission denied"}`, true},
		"exit code 1":                   {`{"tool_name":"run_command","result":"Command exited with code 1.\n\nx"}`, true},
		"exit code 130":                 {`{"tool_name":"run_command","result":"Command exited with code 130."}`, true},
		"negative exit code":            {`{"tool_name":"run_command","result":"Command exited with code -1."}`, true},
		"exit code 0":                   {`{"tool_name":"run_command","result":"Command exited with code 0.\n\nx"}`, false},
		"exit code in the output":       {`{"tool_name":"run_command","result":"Command exited with code 0.\n\nCommand output:\nCommand exited with code 1."}`, false},
		"exit code another tool read":   {`{"tool_name":"mcp_logs_read","result":"Command exited with code 1.\n\nx"}`, false},
		"exit code of an unnamed tool":  {`{"result":"Command exited with code 1.\n\nx"}`, false},
		"another tool's error":          {`{"tool_name":"mcp_logs_read","error":"boom","result":""}`, true},
		"empty result":                  {`{"result":""}`, false},
		"neither error nor result":      {`{}`, false},
		"Gemini CLI error":              {`{"tool_response":{"llmContent":"x","error":{"message":"boom"}}}`, true},
		"Gemini CLI error, no text":     {`{"tool_response":{"error":{}}}`, true},
		"Gemini CLI result":             {`{"tool_response":{"llmContent":"Command exited with code 1."}}`, false},
		"Gemini CLI null error":         {`{"tool_response":{"llmContent":"x","error":null}}`, false},
		"Gemini CLI result as a string": {`{"tool_response":"x"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var in hookInput
			if err := json.Unmarshal([]byte(tc.event), &in); err != nil {
				t.Fatal(err)
			}
			if got := toolFailed(in); got != tc.want {
				t.Fatalf("toolFailed = %v, want %v", got, tc.want)
			}
		})
	}
}

// A failure with no text is still sent; an empty result is not.
func TestAfterToolErrorWithoutText(t *testing.T) {
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	cfg := testConfig(srv.URL)
	afterTool(t, cfg, map[string]any{"error": map[string]any{"type": "timeout"}})
	if got := evaluatedText(t, captured); got != "" || isError(t, (*captured)["payload"]) != true {
		t.Fatalf("expected a failure without text, got %v", (*captured)["payload"])
	}
	*captured = nil
	afterTool(t, cfg, map[string]any{"llmContent": ""})
	if *captured != nil {
		t.Fatalf("an empty result has nothing to evaluate, got %v", *captured)
	}
}

// A denied call never ran: it is neither a failure nor a success.
func TestAntigravityDeniedCallIsNotAResult(t *testing.T) {
	for name, tc := range map[string]struct {
		failed, result string
		sent           bool
	}{
		"by a permission":           {`permission check failed for "cat x"`, "", false},
		"by a hook":                 {"tool call denied by pre-tool hook: no", "", false},
		"with blanks around":        {" tool call denied by pre-tool hook: no", " \n", false},
		"quoted in another error":   {"exit 1: permission check failed for x", "", true},
		"imitated next to a result": {"permission check failed for x", "the output", true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			invokeHookEvent(t, antigravityConfig(srv.URL), "PostToolUse", map[string]any{
				"conversationId": "c", "stepIdx": 3, "error": tc.failed, "result": tc.result,
			})
			if sent := len(*captured) > 0; sent != tc.sent {
				t.Fatalf("sent = %v, want %v: %v", sent, tc.sent, *captured)
			}
			if tc.sent && isError(t, (*captured)["payload"]) != true {
				t.Fatalf("expected a failure, got %v", (*captured)["payload"])
			}
		})
	}
}

func TestEveryChunkOfAFailureSaysSo(t *testing.T) {
	for name, tc := range map[string]struct {
		event map[string]any
		want  any
	}{
		"failure": {map[string]any{"error": numberedLines(300), "result": ""}, true},
		"result":  {map[string]any{"error": "", "result": numberedLines(300)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			seen := make(chan any, maxChunks)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req EvaluateRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				result, _ := req.Payload["result"].(map[string]any)
				seen <- result["isError"]
				reply(w, EvaluateResponse{Status: "allow"})
			}))
			t.Cleanup(srv.Close)
			cfg := antigravityConfig(srv.URL)
			cfg.MaxContentBytes = 2048
			tc.event["conversationId"], tc.event["stepIdx"] = "c", 3
			invokeHookEvent(t, cfg, "PostToolUse", tc.event)
			close(seen)
			if len(seen) < 2 {
				t.Fatalf("expected chunks, got %d requests", len(seen))
			}
			for got := range seen {
				if got != tc.want {
					t.Errorf("isError = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// PostToolUse already reported the failure. The next PreInvocation checks its
// text again and must not count it twice.
func TestAntigravityRereadErrorIsNotASecondFailure(t *testing.T) {
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	invokeHookEvent(t, antigravityConfig(srv.URL), "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 1, "transcriptPath": writeTranscript(t, toolCallStep+failedStep),
	})
	if got := evaluatedText(t, captured); got != "tool failed" || isError(t, (*captured)["payload"]) != nil {
		t.Fatalf("got %q in %v", got, (*captured)["payload"])
	}
}
