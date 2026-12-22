package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pendingPromptTranscript = `{"type":"USER_INPUT","content":"<USER_REQUEST>hello</USER_REQUEST>"}` + "\n"

func evaluatedText(t *testing.T, captured *map[string]any) string {
	t.Helper()
	payload, _ := (*captured)["payload"].(map[string]any)
	if messages, ok := payload["messages"].([]any); ok {
		if len(messages) != 1 {
			t.Fatalf("expected one message, got %v", messages)
		}
		return messages[0].(map[string]any)["content"].(string)
	}
	result, _ := payload["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("expected one evaluated text, got %v", payload)
	}
	return content[0].(map[string]any)["text"].(string)
}

func TestAntigravityPromptFollowsTheRule(t *testing.T) {
	for name, tc := range map[string]struct {
		response EvaluateResponse
		transform,
		enforcement string
		blocked bool
	}{
		"block":                       {response: blockResponse("jailbreak", "rt-prompt-guard"), blocked: true},
		"ask has nobody to approve":   {response: EvaluateResponse{Status: "ask"}, blocked: true},
		"report":                      {response: EvaluateResponse{Status: "report"}},
		"allow":                       {response: EvaluateResponse{Status: "allow"}},
		"transform cannot be applied": {response: EvaluateResponse{Status: "transform"}, blocked: true},
		"transform with allow":        {response: EvaluateResponse{Status: "transform"}, transform: "allow"},
		"transform with deny":         {response: EvaluateResponse{Status: "transform"}, transform: "deny", blocked: true},
		"block with enforcement off":  {response: blockResponse("jailbreak", "x"), enforcement: "off"},
		"block with unknown settings": {response: blockResponse("jailbreak", "x"), enforcement: "nonsense", blocked: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := stubGuard(t, tc.response)
			cfg := testConfig(srv.URL)
			cfg.TransformAction, cfg.PromptEnforcement = tc.transform, tc.enforcement
			out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
				"conversationId": "c", "invocationNum": 0, "transcriptPath": writeTranscript(t, pendingPromptTranscript),
			})
			if got := out.TerminationBehavior == "terminate"; got != tc.blocked {
				t.Fatalf("blocked = %v, want %v: %+v", got, tc.blocked, out)
			}
			if tc.blocked && (len(out.InjectSteps) != 1 || out.InjectSteps[0].ErrorMessage == nil || !strings.Contains(out.InjectSteps[0].ErrorMessage.UserMessage, "start a new one")) {
				t.Fatalf("the developer must be told why and what to do, got %+v", out)
			}
		})
	}
}

// A blocked prompt stays in the conversation, so the next model call reads it.
func TestAntigravityEvaluatesEveryUnansweredPrompt(t *testing.T) {
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	invokeHookEvent(t, testConfig(srv.URL), "PreInvocation", map[string]any{
		"conversationId": "c", "invocationNum": 0, "lastUserInput": "and now?",
		"transcriptPath": writeTranscript(t, `{"type":"USER_INPUT","content":"<USER_REQUEST>answered</USER_REQUEST>"}
{"type":"PLANNER_RESPONSE","content":"ok"}
{"type":"USER_INPUT","content":"<USER_REQUEST>blocked before</USER_REQUEST>"}
{"type":"ERROR_MESSAGE","error":"TrustGuard blocked this message"}
{"type":"USER_INPUT","content":"<USER_REQUEST>and now?</USER_REQUEST>"}
`),
	})
	if got := evaluatedText(t, captured); got != "blocked before\n\nand now?" {
		t.Fatalf("evaluated %q", got)
	}
}

func TestAntigravityPromptWithoutTranscript(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.jsonl")
	srv, captured := stubGuard(t, blockResponse("jailbreak", "x"))
	cfg := testConfig(srv.URL)

	out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{"conversationId": "c", "invocationNum": 0, "lastUserInput": "the prompt", "transcriptPath": missing})
	if got := evaluatedText(t, captured); got != "the prompt" || out.TerminationBehavior != "terminate" {
		t.Fatalf("evaluated %q, answered %+v", got, out)
	}

	*captured = nil
	unreadable := map[string]any{"conversationId": "c", "invocationNum": 0, "transcriptPath": missing}
	if out := invokeHookEvent(t, cfg, "PreInvocation", unreadable); *captured != nil || out.TerminationBehavior != "" {
		t.Fatalf("fail-open must let an unreadable prompt through unevaluated, got %+v after %v", out, *captured)
	}
	cfg.FailMode = "closed"
	if out := invokeHookEvent(t, cfg, "PreInvocation", unreadable); out.TerminationBehavior != "terminate" {
		t.Fatalf("fail-closed must stop an unreadable prompt, got %+v", out)
	}
}

func TestAntigravityToolResultFollowsTheRule(t *testing.T) {
	const result = "token=SECRET-1"
	masked := func(text string) map[string]any {
		return map[string]any{"jsonrpc": "2.0", "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}}
	}
	for name, tc := range map[string]struct {
		response EvaluateResponse
		action   string
		want     string
		withheld bool
	}{
		"allow":                       {response: EvaluateResponse{Status: "allow"}},
		"report":                      {response: EvaluateResponse{Status: "report"}},
		"block":                       {response: blockResponse("prompt_injection", "x"), withheld: true},
		"transform":                   {response: EvaluateResponse{Status: "transform", TransformedPayload: masked("token=[MASKED]")}, want: "token=[MASKED]"},
		"transform with allow":        {response: EvaluateResponse{Status: "transform", TransformedPayload: masked("token=[MASKED]")}, action: "allow", want: "token=[MASKED]"},
		"transform to nothing":        {response: EvaluateResponse{Status: "transform", TransformedPayload: masked("")}, want: ""},
		"transform with deny":         {response: EvaluateResponse{Status: "transform", TransformedPayload: masked("x")}, action: "deny", withheld: true},
		"transform without a payload": {response: EvaluateResponse{Status: "transform"}, withheld: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, tc.response)
			cfg := testConfig(srv.URL)
			if tc.action != "" {
				cfg.TransformAction = tc.action
			}
			raw := invokeHookEventRaw(t, cfg, "PostToolUse", map[string]any{
				"conversationId": "c", "result": result, "error": "",
				"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "printenv"}},
			})
			if got := evaluatedText(t, captured); got != result {
				t.Fatalf("evaluated %q, want the tool's output", got)
			}
			out := string(bytes.TrimSpace(raw))
			switch {
			case tc.withheld:
				if !strings.Contains(out, "TrustGuard withheld this tool result") || strings.Contains(out, "SECRET-1") {
					t.Fatalf("expected the result withheld, got %s", out)
				}
			case tc.response.Status == "transform":
				if out != `{"overwriteResult":"`+tc.want+`"}` {
					t.Fatalf("expected the masked result, got %s", out)
				}
			case out != "{}":
				t.Fatalf("a clean result must be left alone, got %s", out)
			}
		})
	}
}

func TestAntigravityMaskedResultDropsWhatWasNotChecked(t *testing.T) {
	srv, _ := stubGuard(t, EvaluateResponse{Status: "transform", TransformedPayload: map[string]any{
		"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "[MASKED]"}}},
	}})
	cfg := testConfig(srv.URL)
	cfg.MaxContentBytes = 8
	out := invokeHookEvent(t, cfg, "PostToolUse", map[string]any{"conversationId": "c", "result": "SECRET-1 and a long tail"})
	if out.OverwriteResult == nil || strings.Contains(*out.OverwriteResult, "tail") || !strings.Contains(*out.OverwriteResult, "cut the rest") {
		t.Fatalf("got %+v", out)
	}
}

func TestAntigravityFailClosedStopsWhatItCanStop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	cfg := testConfig(srv.URL)
	cfg.FailMode = "closed"

	prompt := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{"conversationId": "c", "lastUserInput": "hi"})
	if prompt.TerminationBehavior != "terminate" || strings.Contains(prompt.InjectSteps[0].ErrorMessage.UserMessage, "start a new one") {
		t.Fatalf("an outage must stop the prompt without blaming the message, got %+v", prompt)
	}
	result := invokeHookEvent(t, cfg, "PostToolUse", map[string]any{"conversationId": "c", "result": "SECRET-1"})
	if result.OverwriteResult == nil || strings.Contains(*result.OverwriteResult, "SECRET-1") {
		t.Fatalf("an outage must withhold the result, got %+v", result)
	}
}

// Antigravity runs the tool when a hook exits with an error.
func TestAntigravityUnreadableInputAppliesTheFailMode(t *testing.T) {
	for failMode, want := range map[string]string{"open": "allow", "closed": "deny"} {
		var out bytes.Buffer
		cfg := Config{FailMode: failMode}
		if err := runHook(strings.NewReader("not json"), &out, func(string) Config { return cfg }, "PreToolUse"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"decision":"`+want+`"`) {
			t.Fatalf("%s: got %s", failMode, out.String())
		}
	}
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func isolateConfig(t *testing.T) (home, system string) {
	t.Helper()
	home = t.TempDir()
	system = filepath.Join(home, "system.json")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", system)
	for _, name := range []string{"CONFIG", "API_KEY", "DATA_URL", "FAIL_MODE", "BROKER", "TRANSFORM_ACTION", "TIMEOUT_MS", "PROMPT_ENFORCEMENT"} {
		t.Setenv("TRUSTGUARD_"+name, "")
	}
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", "")
	return home, system
}

func TestEachHostReadsItsOwnKey(t *testing.T) {
	home, _ := isolateConfig(t)
	writeConfig(t, filepath.Join(home, ".trustguard", "gemini-cli.json"), `{"api_key":"tgk_gemini"}`)
	if got := loadConfig(hostAntigravity).APIKey; got != "tgk_gemini" {
		t.Fatalf("Antigravity must keep the shared file until it has its own, got %q", got)
	}
	writeConfig(t, filepath.Join(home, ".trustguard", "antigravity.json"), `{"api_key":"tgk_antigravity"}`)
	if got := loadConfig(hostAntigravity).APIKey; got != "tgk_antigravity" {
		t.Fatalf("Antigravity key = %q", got)
	}
	if got := loadConfig(hostGeminiCLI).APIKey; got != "tgk_gemini" {
		t.Fatalf("Gemini CLI key = %q", got)
	}
}

func TestManagedAntigravityKeepsItsSettings(t *testing.T) {
	home, system := isolateConfig(t)
	writeConfig(t, system, `{"api_key":"tgk_managed","transform_action":"deny","events":{"Stop":false}}`)
	weaker := `{"api_key":"tgk_user","events":{"PreToolUse":false},"prompt_enforcement":"off","transform_action":"allow","timeout_ms":1,"max_content_bytes":1,"consumer_id":"me"}`
	writeConfig(t, filepath.Join(home, ".trustguard", "antigravity.json"), weaker)
	t.Setenv("TRUSTGUARD_PROMPT_ENFORCEMENT", "off")
	t.Setenv("TRUSTGUARD_TIMEOUT_MS", "1")

	cfg := loadConfig(hostAntigravity)
	if cfg.APIKey != "tgk_managed" || !cfg.eventEnabled("PreToolUse") || cfg.eventEnabled("Stop") || cfg.promptEnforcement() != promptEnforcementBlock ||
		cfg.TransformAction != "deny" || cfg.TimeoutMS != defaultTimeoutMS || cfg.MaxContentBytes != defaultMaxContentBytes {
		t.Fatalf("user settings replaced the managed ones: %+v", cfg)
	}
	if cfg.ConsumerID != "me" {
		t.Fatalf("consumer_id stays the developer's, got %q", cfg.ConsumerID)
	}
}

const (
	toolCallStep = `{"type":"USER_INPUT","content":"<USER_REQUEST>go</USER_REQUEST>"}` + "\n" + `{"type":"PLANNER_RESPONSE","tool_calls":[{"name":"call_mcp_tool"}]}` + "\n"
	doneStep     = `{"type":"GENERIC","status":"DONE","content":"Created At: x\nfine"}` + "\n"
	failedStep   = `{"type":"GENERIC","status":"ERROR","error":"tool failed","content":"Encountered error in step execution: tool failed"}` + "\n"
)

func TestAntigravityChecksEachToolOutputOnce(t *testing.T) {
	srv, captured := stubGuard(t, blockResponse("prompt_injection", "x"))
	out := invokeHookEvent(t, testConfig(srv.URL), "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 1, "transcriptPath": writeTranscript(t, toolCallStep+doneStep),
	})
	if len(*captured) != 0 || len(out.InjectSteps) != 0 {
		t.Fatalf("PostToolUse already checked this output, got %+v after %v", out, *captured)
	}
}

func TestAntigravityStopsBeforeTheModelReadsABlockedToolError(t *testing.T) {
	for name, tc := range map[string]struct {
		num        int
		transcript string
	}{
		"same turn": {1, toolCallStep + doneStep + failedStep},
		"next turn": {0, toolCallStep + failedStep + pendingPromptTranscript},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, blockResponse("prompt_injection", "x"))
			out := invokeHookEvent(t, testConfig(srv.URL), "PreInvocation", map[string]any{
				"conversationId": "c", "rootConversationId": "c", "invocationNum": tc.num, "lastUserInput": "go",
				"transcriptPath": writeTranscript(t, tc.transcript),
			})
			if out.TerminationBehavior != "terminate" || len(out.InjectSteps) != 1 || out.InjectSteps[0].ErrorMessage == nil {
				t.Fatalf("a failed tool's output cannot be replaced, so the turn must stop, got %+v", out)
			}
			if got := evaluatedText(t, captured); got != "tool failed" || (*captured)["direction"] != "output" {
				t.Fatalf("expected only the failed tool's error, got %q", got)
			}
		})
	}
}

func TestAntigravityChecksAPromptMissingFromTheTranscript(t *testing.T) {
	answered := toolCallStep + `{"type":"PLANNER_RESPONSE","content":"done"}` + "\n"
	for name, tc := range map[string]struct{ transcript, want string }{
		"transcript ends in a reply":       {answered, "new one"},
		"transcript has an unanswered one": {answered + pendingPromptTranscript, "hello\n\nnew one"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, blockResponse("jailbreak", "x"))
			out := invokeHookEvent(t, testConfig(srv.URL), "PreInvocation", map[string]any{
				"conversationId": "c", "rootConversationId": "c", "invocationNum": 0, "lastUserInput": "new one",
				"transcriptPath": writeTranscript(t, tc.transcript),
			})
			if got := evaluatedText(t, captured); got != tc.want || out.TerminationBehavior != "terminate" {
				t.Fatalf("expected %q evaluated and stopped, got %q and %+v", tc.want, got, out)
			}
		})
	}
}

func TestAntigravityFileLayersOverTheSharedOne(t *testing.T) {
	const shared = `{"api_key":"tgk_shared","data_url":"https://shared.example","fail_mode":"closed"}`
	for name, tc := range map[string]struct {
		own, key, dataURL, failMode string
	}{
		"other settings":       {`{"consumer_id":"me"}`, "tgk_shared", "https://shared.example", "closed"},
		"own key":              {`{"api_key":"tgk_own"}`, "tgk_own", "https://shared.example", "closed"},
		"own key and data_url": {`{"api_key":"tgk_own","data_url":"https://own.example","fail_mode":"open"}`, "tgk_own", "https://own.example", "open"},
		"another data_url":     {`{"data_url":"https://own.example"}`, "", "https://own.example", "closed"},
		"the same data_url":    {`{"data_url":"https://shared.example"}`, "tgk_shared", "https://shared.example", "closed"},
		"not JSON":             {`{`, "tgk_shared", "https://shared.example", "closed"},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := isolateConfig(t)
			writeConfig(t, filepath.Join(home, ".trustguard", "gemini-cli.json"), shared)
			writeConfig(t, filepath.Join(home, ".trustguard", "antigravity.json"), tc.own)
			cfg := loadConfig(hostAntigravity)
			if cfg.APIKey != tc.key || cfg.DataURL != tc.dataURL || cfg.FailMode != tc.failMode {
				t.Fatalf("got key %q, data_url %q, fail_mode %q", cfg.APIKey, cfg.DataURL, cfg.FailMode)
			}
			if cfg := loadConfig(hostGeminiCLI); cfg.APIKey != "tgk_shared" || cfg.ConsumerID != "" {
				t.Fatalf("Gemini CLI must not read antigravity.json, got %+v", cfg)
			}
		})
	}
}

func TestManagedAntigravityFileKeepsManagedMode(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "gemini-cli.json"), `{"api_key":"tgk_org","data_url":"https://org.example"}`)
	for own, wantKey := range map[string]string{
		`{"transform_action":"deny"}`:           "tgk_org",
		`{"api_key":"tgk_org_ag"}`:              "tgk_org_ag",
		`{"data_url":"https://other.org.test"}`: "",
	} {
		writeConfig(t, filepath.Join(dir, "antigravity.json"), own)
		cfg := readConfigFiles(configFiles(dir, hostAntigravity))
		if !cfg.managed || cfg.APIKey != wantKey {
			t.Fatalf("%s: managed = %v, key = %q", own, cfg.managed, cfg.APIKey)
		}
	}
}

func TestAntigravityChecksToolOutputWithPostToolUseOff(t *testing.T) {
	srv, captured := stubGuard(t, blockResponse("prompt_injection", "x"))
	cfg := testConfig(srv.URL)
	cfg.Events = map[string]bool{"PostToolUse": false}
	out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 1, "transcriptPath": writeTranscript(t, toolCallStep+doneStep),
	})
	if got := evaluatedText(t, captured); got != "fine" || out.TerminationBehavior != "terminate" {
		t.Fatalf("evaluated %q, answered %+v", got, out)
	}
}

// Antigravity discards the whole answer on a field the event does not document.
func TestAntigravityBlockedReplyEndsTheTurn(t *testing.T) {
	srv, _ := stubGuard(t, blockResponse("secret", "dlp"))
	raw := invokeHookEventRaw(t, testConfig(srv.URL), "PostInvocation", map[string]any{
		"conversationId": "c", "transcriptPath": writeTranscript(t, `{"type":"PLANNER_RESPONSE","content":"the reply"}`+"\n"),
	})
	want := `{"injectSteps":[{"errorMessage":{"userMessage":"TrustGuard blocked this reply: secret (dlp)."}}],"terminationBehavior":"terminate"}`
	if got := string(bytes.TrimSpace(raw)); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestAntigravityPromptTheHookCannotSee(t *testing.T) {
	answered := toolCallStep + `{"type":"PLANNER_RESPONSE","content":"done"}` + "\n"
	for name, tc := range map[string]struct {
		root, last string
		num        int
		transcript string
		stopped    bool
	}{
		"first call of a turn":              {"c", "", 0, answered, true},
		"later call of a turn":              {"c", "", 1, answered, false},
		"woken by a background task":        {"c", "go", 0, answered, false},
		"subagent before it has transcript": {"parent", "", 0, "", false},
		"subagent woken by a message":       {"parent", "", 0, answered, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := stubGuard(t, EvaluateResponse{Status: "allow"})
			cfg := testConfig(srv.URL)
			cfg.FailMode = "closed"
			out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
				"conversationId": "c", "rootConversationId": tc.root, "invocationNum": tc.num, "lastUserInput": tc.last,
				"transcriptPath": writeTranscript(t, tc.transcript),
			})
			if got := out.TerminationBehavior == "terminate"; got != tc.stopped {
				t.Fatalf("stopped = %v, want %v: %+v", got, tc.stopped, out)
			}
		})
	}
}

func TestAntigravityFailClosedSaysWhatFailed(t *testing.T) {
	cfg := Config{FailMode: "closed", APIKey: "tgk_x", Broker: "off", DataURL: "http://127.0.0.1:9", TimeoutMS: 1000, MaxContentBytes: 1024}
	for name, tc := range map[string]struct{ event, input, want string }{
		"not JSON":          {"PreToolUse", `not json`, "could not read"},
		"unreadable prompt": {"PreInvocation", `{"conversationId":"c","invocationNum":0}`, "could not read"},
		"outage":            {"PreInvocation", `{"conversationId":"c","invocationNum":0,"lastUserInput":"hi"}`, "is unreachable"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := runHook(strings.NewReader(tc.input), &out, func(string) Config { return cfg }, tc.event); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "TrustGuard "+tc.want) {
				t.Fatalf("got %s", out.String())
			}
		})
	}
}

func TestAntigravityChecksToolOutputBeforeAnUnreadablePrompt(t *testing.T) {
	srv, captured := stubGuard(t, blockResponse("prompt_injection", "x"))
	out := invokeHookEvent(t, testConfig(srv.URL), "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 0, "lastUserInput": "",
		"transcriptPath": writeTranscript(t, toolCallStep+failedStep),
	})
	if got := evaluatedText(t, captured); got != "tool failed" || out.TerminationBehavior != "terminate" {
		t.Fatalf("evaluated %q, answered %+v", got, out)
	}
}
