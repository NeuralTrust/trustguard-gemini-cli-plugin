package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
)

const transcriptTailBytes = 8 << 20

var userRequestRE = regexp.MustCompile(`(?s)<USER_REQUEST>(.*?)</USER_REQUEST>`)

// transcriptTurn is the latest user turn in an Antigravity JSONL transcript.
// The file format is not a public contract; callers fall back when ok is false.
type transcriptTurn struct {
	// prompt is every user message since the latest PLANNER_RESPONSE. A message
	// blocked before the model stays in the conversation with no reply, and the
	// next model call reads it with the new one.
	prompt        string
	reply         string
	promptPending bool
	replyReady    bool
	ok            bool
	// toolOutputs are the tool steps after the latest PLANNER_RESPONSE: the
	// results the next model call is about to read.
	toolOutputs []string
	// toolErrors are the toolOutputs of the calls that failed.
	toolErrors []string
	// cut is set when the part of the file that was read starts after the
	// latest PLANNER_RESPONSE, so tool output before it is missing.
	cut bool
}

func transcriptPathOf(in hookInput) string {
	if p := strings.TrimSpace(in.TranscriptPathAG); p != "" {
		return p
	}
	return strings.TrimSpace(in.TranscriptPath)
}

// readTranscriptSteps decodes the steps in at most the last 8 MiB of path,
// skipping lines that are not JSON objects. A missing file yields nil. partial
// reports a longer file.
func readTranscriptSteps(path string) (steps []map[string]any, partial bool) {
	if strings.TrimSpace(path) == "" {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false
	}
	size := info.Size()
	start := int64(0)
	if size > transcriptTailBytes {
		start = size - transcriptTailBytes
	}
	if _, err := f.Seek(start, 0); err != nil {
		return nil, false
	}
	buf := make([]byte, size-start)
	n, _ := io.ReadFull(f, buf)
	if n == 0 {
		return nil, false
	}
	buf = buf[:n]
	if start > 0 {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}

	for _, line := range bytes.Split(buf, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil || obj == nil {
			continue
		}
		steps = append(steps, obj)
	}
	return steps, start > 0
}

// readTranscriptTurn returns the latest user turn. reply is the text of the
// latest PLANNER_RESPONSE in that turn; a response that only calls tools has
// none, so replyReady is false until the model writes text.
//
// Antigravity writes a tool step only after PostToolUse has run, so tool
// output is first readable on the next PreInvocation.
func readTranscriptTurn(path string) transcriptTurn {
	var turn transcriptTurn
	steps, partial := readTranscriptSteps(path)
	answered := false
	for _, obj := range steps {
		switch stepKind(obj) {
		case "USER_INPUT":
			turn.ok = true
			if turn.promptPending && turn.prompt != "" {
				turn.prompt += "\n\n" + stepBody(obj)
			} else {
				turn.prompt = stepBody(obj)
			}
			turn.promptPending = true
			turn.reply = ""
			turn.replyReady = false
		case "PLANNER_RESPONSE":
			turn.ok = true
			answered = true
			turn.reply = stepBody(obj)
			turn.promptPending = false
			turn.replyReady = turn.reply != ""
			turn.toolOutputs, turn.toolErrors = nil, nil
		default:
			if text := toolStepOutput(obj); text != "" && !turn.promptPending {
				turn.toolOutputs = append(turn.toolOutputs, text)
				if failed, _ := obj["error"].(string); strings.TrimSpace(failed) != "" {
					turn.toolErrors = append(turn.toolErrors, text)
				}
			}
		}
	}
	turn.cut = partial && !answered
	return turn
}

// toolStepOutput is what a GENERIC (tool) step produced: its error when it
// failed, otherwise its content without Antigravity's timing header.
func toolStepOutput(obj map[string]any) string {
	if kind, _ := obj["type"].(string); kind != "GENERIC" {
		return ""
	}
	if msg, _ := obj["error"].(string); strings.TrimSpace(msg) != "" {
		return strings.TrimSpace(msg)
	}
	content, _ := obj["content"].(string)
	return stripStepHeader(content)
}

// stripStepHeader drops the "Created At:" / "Completed At:" lines Antigravity
// puts before a tool step's output.
func stripStepHeader(content string) string {
	lines := strings.Split(content, "\n")
	i := 0
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "Created At:") || strings.HasPrefix(line, "Completed At:") {
			i++
			continue
		}
		break
	}
	return strings.TrimSpace(strings.Join(lines[i:], "\n"))
}

func stepKind(obj map[string]any) string {
	for _, key := range []string{"type", "stepType", "kind", "step", "name", "role"} {
		switch v := obj[key].(type) {
		case string:
			switch strings.ToUpper(strings.TrimSpace(v)) {
			case "USER_INPUT", "PLANNER_RESPONSE":
				return strings.ToUpper(strings.TrimSpace(v))
			}
		case map[string]any:
			if kind := stepKind(v); kind != "" {
				return kind
			}
		}
	}
	return ""
}

func stepBody(obj map[string]any) string {
	for _, key := range []string{"text", "message", "response", "output", "content"} {
		switch v := obj[key].(type) {
		case string:
			s := strings.TrimSpace(v)
			if s == "" || strings.EqualFold(s, "PLANNER_RESPONSE") || strings.EqualFold(s, "USER_INPUT") {
				continue
			}
			if m := userRequestRE.FindStringSubmatch(s); len(m) == 2 {
				return strings.TrimSpace(m[1])
			}
			return s
		}
	}
	return ""
}

// overwriteArgs is the tool-arg rewrite a transform asks for. The hook never
// applies it: a non-nil result only means the server tried to change
// arguments that are executed.
func overwriteArgs(in hookInput, payload map[string]any) map[string]any {
	if len(payload) == 0 {
		return nil
	}
	// Tool calls are sent as MCP tools/call, so a transform comes back with
	// the rewritten arguments under params.arguments.
	if params, ok := payload["params"].(map[string]any); ok {
		if args, ok := params["arguments"].(map[string]any); ok {
			payload = args
		}
	}
	if _, ok := payload["CommandLine"]; ok {
		return payload
	}
	if cmd, ok := payload["input"].(string); ok && strings.TrimSpace(cmd) != "" && in.ToolName == antigravityShellTool {
		return map[string]any{"CommandLine": cmd}
	}
	if cmd, ok := payload["command"].(string); ok && strings.TrimSpace(cmd) != "" && in.ToolName == antigravityShellTool {
		return map[string]any{"CommandLine": cmd}
	}
	return nil
}
