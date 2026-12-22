package main

import (
	"encoding/json"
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

// TrustGuard joins a result with its call by conversationId and stepIdx.
func TestAntigravityResultReachesTrustGuard(t *testing.T) {
	for name, tc := range map[string]struct {
		raw, text, tool string
		step            float64
	}{
		"failed tool":    {capturedFailedEdit, "target content not found in the file; the Target must exactly match existing file text, including whitespace", "edit_file", 14},
		"failed command": {capturedFailedCommand, capturedEvent(t, capturedFailedCommand)["result"].(string), "run_command", 16},
		"command":        {capturedCommand, "Command exited with code 0.\n\nCommand output:\nmarker\r\n", "run_command", 2},
	} {
		t.Run(name, func(t *testing.T) {
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			invokeHookEvent(t, antigravityConfig(srv.URL), "PostToolUse", capturedEvent(t, tc.raw))
			if got := evaluatedText(t, captured); got != tc.text {
				t.Fatalf("evaluated %q, want %q", got, tc.text)
			}
			if (*captured)["direction"] != "output" || (*captured)["protocol"] != "mcp" {
				t.Fatalf("expected an mcp output evaluation, got %v", *captured)
			}
			event := attr(t, captured, "antigravity")
			call, _ := event["toolCall"].(map[string]any)
			if event["conversationId"] != "conv_1" || event["stepIdx"] != tc.step || call["name"] != tc.tool {
				t.Fatalf("the result lost what joins it with its call, got %v", event)
			}
		})
	}
}
