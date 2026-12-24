package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	chunkSecret = "SECRET-0123456789"
	chunkMask   = "[MASKED]"
)

// chunkGuard answers each evaluated text and rejects one over limit bytes.
func chunkGuard(t *testing.T, limit int, answer func(text string, w http.ResponseWriter)) (Config, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req EvaluateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		text := ""
		if messages, ok := req.Payload["messages"].([]any); ok {
			text, _ = messages[0].(map[string]any)["content"].(string)
		} else {
			text, _ = maskedToolResult(req.Payload)
			if len(text) > limit {
				t.Errorf("a chunk holds %d bytes, over %d", len(text), limit)
			}
		}
		answer(text, w)
	}))
	t.Cleanup(srv.Close)
	cfg := antigravityConfig(srv.URL)
	cfg.MaxContentBytes = limit
	return cfg, calls
}

func reply(w http.ResponseWriter, res EvaluateResponse) { _ = json.NewEncoder(w).Encode(res) }

func maskAnswer(text string, w http.ResponseWriter) {
	masked := strings.ReplaceAll(text, chunkSecret, chunkMask)
	if masked == text {
		reply(w, EvaluateResponse{Status: "allow"})
		return
	}
	reply(w, EvaluateResponse{Status: "transform", TransformedPayload: map[string]any{
		"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": masked}}},
	}})
}

func blockAnswer(text string, w http.ResponseWriter) {
	if strings.Contains(text, chunkSecret) {
		reply(w, blockResponse("secret", "x"))
		return
	}
	reply(w, EvaluateResponse{Status: "allow"})
}

func numberedLines(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "line %05d ñ€ some output\n", i)
	}
	return b.String()
}

func postResult(t *testing.T, cfg Config, result string) hookOutput {
	t.Helper()
	return invokeHookEvent(t, cfg, "PostToolUse", map[string]any{"conversationId": "c", "stepIdx": 3, "result": result})
}

func withheld(out hookOutput) bool {
	return out.OverwriteResult != nil && strings.Contains(*out.OverwriteResult, "withheld")
}

func TestChunksEvaluateTheWholeResult(t *testing.T) {
	text := numberedLines(400)
	for name, body := range map[string]string{"at the end": text + chunkSecret, "at the start": chunkSecret + text} {
		cfg, _ := chunkGuard(t, 2048, blockAnswer)
		if out := postResult(t, cfg, body); !withheld(out) {
			t.Errorf("%s: got %+v", name, out)
		}
	}
	cfg, calls := chunkGuard(t, 2048, blockAnswer)
	if out := postResult(t, cfg, text); out.OverwriteResult != nil || calls.Load() < 6 {
		t.Errorf("clean: got %+v after %d calls", out, calls.Load())
	}
}

func TestChunksCatchAValueAtEveryOffset(t *testing.T) {
	filler := strings.Repeat("ñabc ", 90)
	for at := 0; at <= len(filler); at++ {
		if at < len(filler) && filler[at]&0xC0 == 0x80 {
			continue
		}
		text := filler[:at] + chunkSecret + filler[at:]
		found := false
		chunks, rest := splitChunks(text, 200)
		if rest != "" {
			t.Fatalf("%d bytes left out", len(rest))
		}
		for _, c := range chunks {
			found = found || strings.Contains(c.text, chunkSecret)
			if len(c.text) > 200 || strings.ToValidUTF8(c.text, "?") != c.text {
				t.Fatalf("bad chunk %q", c.text)
			}
		}
		if !found {
			t.Fatalf("offset %d: the value is whole in no chunk", at)
		}
	}
}

func TestSplitChunksAlwaysAdvances(t *testing.T) {
	for _, text := range []string{"€€€€€€€€", "\n\n\n\n\n\n\n\n\n", "a€\nb€\n"} {
		for size := 1; size < 12; size++ {
			chunks, rest := splitChunks(text, size)
			if last := chunks[len(chunks)-1]; rest == "" && last.start+len(last.text) != len(text) {
				t.Fatalf("%q by %d: got %+v", text, size, chunks)
			}
		}
	}
}

func TestChunksRebuildTheMaskedText(t *testing.T) {
	lines := strings.SplitAfter(numberedLines(400), "\n")
	for _, i := range []int{5, 130, 131, 260, 395} {
		lines[i] = "key " + chunkSecret + "\n"
	}
	text := strings.Join(lines, "")
	cfg, _ := chunkGuard(t, 3000, maskAnswer)
	out := postResult(t, cfg, text)
	want := strings.ReplaceAll(text, chunkSecret, chunkMask)
	if out.OverwriteResult == nil || (*out.OverwriteResult != want && !withheld(out)) {
		t.Fatalf("got %+v", out)
	}
	if withheld(out) {
		t.Fatal("no value sits on a cut, so the text can be rebuilt")
	}
}

// Whatever the value's place, the answer is the masked text or a notice.
func TestChunksNeverShowAMaskedValueOrRepeatText(t *testing.T) {
	filler := numberedLines(60)
	rebuilt := 0
	for at := 0; at <= len(filler); at += 31 {
		text := filler[:at-at%32] + chunkSecret + filler[at-at%32:]
		if strings.ToValidUTF8(text, "") != text {
			continue
		}
		cfg, _ := chunkGuard(t, 600, maskAnswer)
		out := postResult(t, cfg, text)
		switch {
		case withheld(out):
		case out.OverwriteResult != nil && *out.OverwriteResult == strings.ReplaceAll(text, chunkSecret, chunkMask):
			rebuilt++
		default:
			t.Fatalf("offset %d: got %+v", at, out)
		}
	}
	if rebuilt < 20 {
		t.Fatalf("only %d texts were rebuilt", rebuilt)
	}
}

func TestStitchRefusesAnOverlapItCannotAlign(t *testing.T) {
	chunks := []textChunk{{0, "aaaa " + chunkSecret + " b"}, {5, chunkSecret + " b cccc"}}
	if got, ok := stitchChunks(chunks, []string{"aaaa [M] b", "[M] b cccc"}, ""); ok {
		t.Fatalf("got %q", got)
	}
	if got, ok := stitchChunks(chunks, []string{"aaaa " + chunkSecret + " b", chunkSecret + " b [M]"}, "!"); !ok || got != "aaaa "+chunkSecret+" b [M]!" {
		t.Fatalf("got %q %v", got, ok)
	}
}

func TestChunkFailure(t *testing.T) {
	text := numberedLines(200) + "BROKEN\n" + numberedLines(200)
	failing := func(next func(string, http.ResponseWriter)) func(string, http.ResponseWriter) {
		return func(text string, w http.ResponseWriter) {
			if strings.Contains(text, "BROKEN") {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next(text, w)
		}
	}
	masked := text + chunkSecret
	for _, tc := range []struct {
		name, mode, text string
		answer           func(string, http.ResponseWriter)
		check            func(hookOutput) bool
	}{
		{"open", "open", text, blockAnswer, func(o hookOutput) bool { return o.OverwriteResult == nil }},
		{"closed", "closed", text, blockAnswer, withheld},
		{"open keeps a block", "open", masked, blockAnswer, withheld},
		{"open keeps a mask", "open", masked, maskAnswer, func(o hookOutput) bool {
			return o.OverwriteResult != nil && *o.OverwriteResult == text+chunkMask
		}},
	} {
		cfg, _ := chunkGuard(t, 2048, failing(tc.answer))
		cfg.FailMode = tc.mode
		if out := postResult(t, cfg, tc.text); !tc.check(out) {
			t.Errorf("%s: got %+v", tc.name, out)
		}
	}
}

func TestChunksOverTheMaximum(t *testing.T) {
	text := numberedLines(3000)
	cfg, calls := chunkGuard(t, 1024, maskAnswer)
	cfg.FailMode = "closed"
	if out := postResult(t, cfg, text); !withheld(out) || calls.Load() != 0 {
		t.Fatalf("closed: got %+v after %d calls", out, calls.Load())
	}
	cfg.FailMode = "open"
	if out := postResult(t, cfg, text); out.OverwriteResult != nil || calls.Load() != maxChunks {
		t.Fatalf("open: got %+v after %d calls", out, calls.Load())
	}
	if out := postResult(t, cfg, chunkSecret+text); out.OverwriteResult == nil || *out.OverwriteResult != chunkMask+text {
		t.Fatal("open must keep a mask found in the part that was checked")
	}
}

func TestChunksStopAtTheDeadline(t *testing.T) {
	for _, mode := range []string{"open", "closed"} {
		cfg, _ := chunkGuard(t, 1024, func(_ string, w http.ResponseWriter) {
			time.Sleep(200 * time.Millisecond)
			reply(w, EvaluateResponse{Status: "allow"})
		})
		cfg.FailMode, cfg.budget = mode, 300*time.Millisecond
		start := time.Now()
		out := postResult(t, cfg, numberedLines(400))
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: took %s", mode, took)
		}
		if withheld(out) != (mode == "closed") {
			t.Errorf("%s: got %+v", mode, out)
		}
	}
}

func TestSlowToolOutputLeavesTimeForThePrompt(t *testing.T) {
	var prompts atomic.Int32
	cfg, _ := chunkGuard(t, 1024, func(text string, w http.ResponseWriter) {
		if text == "next question" {
			prompts.Add(1)
			reply(w, blockResponse("jailbreak", "x"))
			return
		}
		time.Sleep(200 * time.Millisecond)
		reply(w, EvaluateResponse{Status: "allow"})
	})
	cfg.budget = 500 * time.Millisecond
	step, _ := json.Marshal(map[string]any{"type": "GENERIC", "content": "", "error": numberedLines(400)})
	out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 0, "lastUserInput": "next question",
		"transcriptPath": writeTranscript(t, toolCallStep+string(step)+"\n"),
	})
	if prompts.Load() != 1 || out.TerminationBehavior != "terminate" {
		t.Fatalf("got %+v after %d prompts", out, prompts.Load())
	}
}

func TestChunksCoverAFailedToolsError(t *testing.T) {
	step, _ := json.Marshal(map[string]any{"type": "GENERIC", "content": "", "error": numberedLines(400) + chunkSecret})
	for name, answer := range map[string]func(string, http.ResponseWriter){"block": blockAnswer, "mask": maskAnswer} {
		cfg, _ := chunkGuard(t, 2048, answer)
		out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
			"conversationId": "c", "rootConversationId": "c", "invocationNum": 1,
			"transcriptPath": writeTranscript(t, toolCallStep+string(step)+"\n"),
		})
		if out.TerminationBehavior != "terminate" {
			t.Errorf("%s: got %+v", name, out)
		}
	}
}

func TestToolOutputLargerThanTheTranscriptTail(t *testing.T) {
	step, _ := json.Marshal(map[string]any{"type": "GENERIC", "content": "", "error": strings.Repeat("x", transcriptTailBytes)})
	path := writeTranscript(t, toolCallStep+string(step)+"\n")
	for mode, want := range map[string]string{"open": "", "closed": "terminate"} {
		cfg, _ := chunkGuard(t, 2048, blockAnswer)
		cfg.FailMode = mode
		out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
			"conversationId": "c", "rootConversationId": "c", "invocationNum": 1, "transcriptPath": path,
		})
		if out.TerminationBehavior != want {
			t.Errorf("%s: got %+v", mode, out)
		}
	}
}

func TestHookInputOverTheLimit(t *testing.T) {
	for mode, want := range map[string]bool{"open": false, "closed": true} {
		cfg, _ := chunkGuard(t, 2048, blockAnswer)
		cfg.FailMode = mode
		if out := postResult(t, cfg, strings.Repeat("x", maxHookInputBytes)); withheld(out) != want {
			t.Errorf("%s: got %+v", mode, out)
		}
	}
}

func TestEvaluateAnswerAsLargeAsTheRequest(t *testing.T) {
	text := strings.Repeat("some output ", 200_000) + chunkSecret
	want := strings.ReplaceAll(text, chunkSecret, chunkMask)
	cfg, _ := chunkGuard(t, 4<<20, maskAnswer)
	if out := postResult(t, cfg, text); out.OverwriteResult == nil || *out.OverwriteResult != want {
		t.Error("direct: the masked text must reach the model")
	}
}

func TestChunkRequestsCarryTheirPosition(t *testing.T) {
	seen := make(chan map[string]any, maxChunks)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EvaluateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		event, _ := req.Attributes["antigravity"].(map[string]any)
		if req.SessionID != "c" || event["conversationId"] != "c" || event["stepIdx"] != float64(3) || r.ContentLength > 4096 {
			t.Errorf("got %d bytes, session %q, event %v", r.ContentLength, req.SessionID, event)
		}
		if event["plugin_version"] != integrationVersion || event["ci"] != "true" {
			t.Errorf("a chunk lost what the plugin adds, got %v", event)
		}
		part, _ := event["chunk"].(map[string]any)
		seen <- part
		reply(w, EvaluateResponse{Status: "allow"})
	}))
	t.Cleanup(srv.Close)
	cfg := testConfig(srv.URL)
	cfg.MaxContentBytes = 2048
	cfg.ci = true
	postResult(t, cfg, numberedLines(300))
	close(seen)
	got := map[float64]bool{}
	for part := range seen {
		index, _ := part["index"].(float64)
		got[index] = true
		if part["total"] != float64(cap(seen)) && part["total"].(float64) < 2 {
			t.Errorf("got %v", part)
		}
	}
	if len(got) < 2 || !got[1] || !got[float64(len(got))] {
		t.Fatalf("got positions %v", got)
	}
}

func TestChunksKeepABlock(t *testing.T) {
	cfg, calls := chunkGuard(t, 1024, func(text string, w http.ResponseWriter) {
		if !strings.Contains(text, chunkSecret) {
			time.Sleep(50 * time.Millisecond)
		}
		blockAnswer(text, w)
	})
	cfg.FailMode = "closed"
	out := postResult(t, cfg, chunkSecret+numberedLines(400))
	if !withheld(out) || !strings.Contains(*out.OverwriteResult, blockedResultMessage) {
		t.Fatalf("got %+v", out)
	}
	if calls.Load() > chunkParallel+1 {
		t.Fatal("a block must stop the chunks that have not started")
	}
}

func TestChunksWithholdAMaskTheyCannotRead(t *testing.T) {
	cfg, _ := chunkGuard(t, 1024, func(text string, w http.ResponseWriter) {
		if strings.Contains(text, chunkSecret) {
			reply(w, EvaluateResponse{Status: "transform"})
			return
		}
		reply(w, EvaluateResponse{Status: "allow"})
	})
	if out := postResult(t, cfg, numberedLines(100)+chunkSecret); !withheld(out) {
		t.Fatalf("got %+v", out)
	}
}

func TestChunksStopTheTurnWhenOneAsks(t *testing.T) {
	cfg, _ := chunkGuard(t, 1024, func(text string, w http.ResponseWriter) {
		if strings.HasPrefix(text, "line 00000") {
			reply(w, EvaluateResponse{Status: "ask"})
			return
		}
		maskAnswer(text, w)
	})
	step, _ := json.Marshal(map[string]any{"type": "GENERIC", "content": "", "error": numberedLines(100) + chunkSecret})
	out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 1,
		"transcriptPath": writeTranscript(t, toolCallStep+string(step)+"\n"),
	})
	if out.TerminationBehavior != "terminate" {
		t.Fatalf("got %+v", out)
	}
}

func TestChunksWithoutAKeyPassThrough(t *testing.T) {
	cfg, calls := chunkGuard(t, 1024, blockAnswer)
	cfg.APIKey, cfg.FailMode = "", "closed"
	if out := postResult(t, cfg, numberedLines(100)); out.OverwriteResult != nil || calls.Load() != 0 {
		t.Fatalf("got %+v after %d calls", out, calls.Load())
	}
}

func TestChunksRunAFewAtATimeWithinTimeout(t *testing.T) {
	var running, most atomic.Int32
	cfg, _ := chunkGuard(t, 1024, func(_ string, w http.ResponseWriter) {
		most.Store(max(most.Load(), running.Add(1)))
		time.Sleep(50 * time.Millisecond)
		running.Add(-1)
		reply(w, EvaluateResponse{Status: "allow"})
	})
	postResult(t, cfg, numberedLines(400))
	if n := most.Load(); n < 2 || n > chunkParallel {
		t.Errorf("%d chunks at a time", n)
	}
	cfg.TimeoutMS, cfg.FailMode = 10, "closed"
	if out := postResult(t, cfg, numberedLines(400)); !withheld(out) {
		t.Errorf("timeout_ms must bound each chunk, got %+v", out)
	}
}

func TestAnswerOverTheLimitIsAFailure(t *testing.T) {
	cfg, _ := chunkGuard(t, 1024, func(_ string, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"status":"allow"}` + strings.Repeat(" ", 2<<20)))
	})
	cfg.FailMode = "closed"
	if out := postResult(t, cfg, "short"); !withheld(out) {
		t.Fatalf("got %+v", out)
	}
}

func TestLongConversationIsNotCutOutput(t *testing.T) {
	old, _ := json.Marshal(map[string]any{"type": "GENERIC", "content": strings.Repeat("x", transcriptTailBytes)})
	cfg, _ := chunkGuard(t, 2048, blockAnswer)
	cfg.FailMode = "closed"
	out := invokeHookEvent(t, cfg, "PreInvocation", map[string]any{
		"conversationId": "c", "rootConversationId": "c", "invocationNum": 1,
		"transcriptPath": writeTranscript(t, string(old)+"\n"+toolCallStep+failedStep),
	})
	if out.TerminationBehavior != "" {
		t.Fatalf("got %+v", out)
	}
}

func afterTool(t *testing.T, cfg Config, response any) hookOutput {
	t.Helper()
	return invokeHook(t, cfg, map[string]any{
		"hook_event_name": "AfterTool", "session_id": "s", "tool_name": "mcp_files_read",
		"mcp_context":   map[string]any{"server_name": "files", "tool_name": "read"},
		"tool_response": response,
	})
}

func TestAfterToolChecksTheWholeResult(t *testing.T) {
	text := numberedLines(400)
	parts := []any{map[string]any{"text": text}, map[string]any{"text": chunkSecret}}
	for name, response := range map[string]any{
		"one text": map[string]any{"llmContent": text + chunkSecret},
		"parts":    map[string]any{"llmContent": parts},
		"error":    map[string]any{"error": map[string]any{"message": text + chunkSecret}},
	} {
		for verdict, answer := range map[string]func(string, http.ResponseWriter){"block": blockAnswer, "mask": maskAnswer} {
			cfg, _ := chunkGuard(t, 2048, answer)
			out := afterTool(t, cfg, response)
			if out.Decision != "deny" || out.OverwriteResult != nil || strings.Contains(out.Reason, chunkSecret) {
				t.Errorf("%s, %s: got %+v", name, verdict, out)
			}
		}
	}
	cfg, calls := chunkGuard(t, 2048, blockAnswer)
	if out := afterTool(t, cfg, map[string]any{"llmContent": text}); out.Decision != "" || calls.Load() < 6 {
		t.Errorf("clean: got %+v after %d calls", out, calls.Load())
	}
}

// longestOutput is the longest text of one line whose end the chunks reach.
func longestOutput(size int) int {
	n := size
	for {
		if _, rest := splitChunks(strings.Repeat("x", n+1), size); rest != "" {
			return n
		}
		n++
	}
}

func TestAfterToolErrorTakesNoRoomFromTheOutput(t *testing.T) {
	const size = 1024
	full := strings.Repeat("x", longestOutput(size)-len(chunkSecret))
	for name, tc := range map[string]struct{ output, failure string }{
		"at the end of the longest output":  {full + chunkSecret, strings.Repeat("e", 200)},
		"in the error":                      {full, "boom " + chunkSecret},
		"in the error of a short output":    {"generic text", strings.Repeat("e", size-100) + chunkSecret},
		"at the end of a long error":        {"generic text", numberedLines(200) + chunkSecret},
		"where a long error is cut":         {"generic text", strings.Repeat("e", size-5) + chunkSecret},
		"at the end of an output that fits": {strings.Repeat("x", size-len(chunkSecret)) + chunkSecret, "boom"},
	} {
		t.Run(name, func(t *testing.T) {
			response := map[string]any{"llmContent": tc.output, "error": map[string]any{"message": tc.failure}}
			for verdict, answer := range map[string]func(string, http.ResponseWriter){"block": blockAnswer, "mask": maskAnswer} {
				cfg, calls := chunkGuard(t, size, answer)
				out := afterTool(t, cfg, response)
				if out.Decision != "deny" || strings.Contains(out.Reason, chunkSecret) {
					t.Errorf("%s: got %+v", verdict, out)
				}
				if calls.Load() > maxChunks+1 {
					t.Errorf("%s: %d calls", verdict, calls.Load())
				}
			}
		})
	}
	t.Run("clean", func(t *testing.T) {
		cfg, calls := chunkGuard(t, size, blockAnswer)
		cfg.FailMode = "closed"
		out := afterTool(t, cfg, map[string]any{"llmContent": full, "error": map[string]any{"message": "boom"}})
		if out.Decision != "" || calls.Load() != maxChunks+1 {
			t.Errorf("got %+v after %d calls", out, calls.Load())
		}
	})
	t.Run("clean error over one chunk", func(t *testing.T) {
		for _, mode := range []string{"open", "closed"} {
			cfg, _ := chunkGuard(t, size, blockAnswer)
			cfg.FailMode = mode
			out := afterTool(t, cfg, map[string]any{"llmContent": "x", "error": map[string]any{"message": strings.Repeat("e", size+1)}})
			if out.Decision != "" {
				t.Errorf("%s: got %+v", mode, out)
			}
		}
	})
	t.Run("error over the chunks left", func(t *testing.T) {
		for mode, want := range map[string]string{"open": "", "closed": "deny"} {
			cfg, _ := chunkGuard(t, size, blockAnswer)
			cfg.FailMode = mode
			out := afterTool(t, cfg, map[string]any{"llmContent": full, "error": map[string]any{"message": strings.Repeat("e", size+1)}})
			if out.Decision != want {
				t.Errorf("%s: got %+v", mode, out)
			}
		}
	})
}

func TestAfterToolChunkFailure(t *testing.T) {
	for mode, want := range map[string]string{"open": "", "closed": "deny"} {
		cfg, _ := chunkGuard(t, 1024, blockAnswer)
		cfg.FailMode = mode
		if out := afterTool(t, cfg, map[string]any{"llmContent": numberedLines(3000)}); out.Decision != want {
			t.Errorf("%s, over the maximum: got %+v", mode, out)
		}
		cfg, _ = chunkGuard(t, 1024, func(_ string, w http.ResponseWriter) {
			time.Sleep(200 * time.Millisecond)
			reply(w, EvaluateResponse{Status: "allow"})
		})
		cfg.FailMode, cfg.budget = mode, 300*time.Millisecond
		if out := afterTool(t, cfg, map[string]any{"llmContent": numberedLines(400)}); out.Decision != want {
			t.Errorf("%s, out of time: got %+v", mode, out)
		}
		cfg, _ = chunkGuard(t, 1024, blockAnswer)
		cfg.FailMode = mode
		var stdout strings.Builder
		event := `{"hook_event_name":"AfterTool","tool_response":{"llmContent":"` + strings.Repeat("x", maxHookInputBytes) + `"}}`
		err := runHook(strings.NewReader(event), &stdout, func(string) Config { return cfg }, "")
		if denied := strings.Contains(stdout.String(), `"decision":"deny"`); denied != (mode == "closed") || (err != nil) != (mode == "open") {
			t.Errorf("%s, event over the limit: got %q, %v", mode, stdout.String(), err)
		}
	}
}

// One evaluation ignores a gate's ask here, so a chunk's must not add up to more.
func TestAfterToolChunksIgnoreAGateAsk(t *testing.T) {
	cfg, _ := chunkGuard(t, 1024, func(text string, w http.ResponseWriter) {
		if strings.HasPrefix(text, "line 00000") {
			reply(w, EvaluateResponse{Status: "ask"})
			return
		}
		reply(w, EvaluateResponse{Status: "allow"})
	})
	if out := afterTool(t, cfg, map[string]any{"llmContent": numberedLines(100) + chunkSecret}); out.Decision != "" {
		t.Fatalf("got %+v", out)
	}
}

func TestAfterToolChunksCarryTheToolCall(t *testing.T) {
	var parts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EvaluateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		event, _ := req.Attributes["gemini_cli"].(map[string]any)
		server, _ := event["mcp_context"].(map[string]any)
		if req.SessionID != "s" || event["tool_name"] != "mcp_files_read" || server["server_name"] != "files" {
			t.Errorf("session %q, event %v", req.SessionID, event)
		}
		if event["chunk"] != nil {
			parts.Add(1)
		}
		reply(w, EvaluateResponse{Status: "allow"})
	}))
	t.Cleanup(srv.Close)
	cfg := testConfig(srv.URL)
	cfg.MaxContentBytes = 2048
	afterTool(t, cfg, map[string]any{"llmContent": numberedLines(300)})
	if parts.Load() < 2 {
		t.Fatalf("%d chunks", parts.Load())
	}
}

// The stricter chunk explains the answer, whichever comes first.
func TestStrongerVerdictSaysWhy(t *testing.T) {
	ask := verdict{permission: permissionAsk, reason: "Payroll data needs approval."}
	mask := verdict{permission: permissionDeny, fromTransform: true, label: "secret (dlp)"}
	block := verdict{permission: permissionDeny, reason: "Payroll data is not allowed."}
	ordered := []verdict{{permission: permissionAllow}, ask, mask, block}
	for i, weak := range ordered {
		for _, strong := range ordered[i+1:] {
			for _, got := range []verdict{strongerVerdict(weak, strong), strongerVerdict(strong, weak)} {
				if got.permission != strong.permission || got.why() != strong.why() {
					t.Errorf("%q over %q: got %+v", strong.why(), weak.why(), got)
				}
			}
		}
	}
}
