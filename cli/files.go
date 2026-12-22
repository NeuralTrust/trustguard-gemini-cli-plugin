package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"path"
	"path/filepath"
	"strings"
)

// maxFileBytes is the most file content sent with one tool result. In base64 it
// stays within the body TrustGuard and the TrustSensor broker accept.
const maxFileBytes = 6 << 20

// fileTimeoutMS is the least time a file gets: reading a scanned page takes
// longer than checking text. It fits in the budget of one event.
const fileTimeoutMS = 15000

// toolFile is a file the model reads as such, not as text: a PDF or an image.
type toolFile struct {
	name        string
	contentType string
	data        string
}

type inlinePart struct {
	InlineData *struct {
		MIMEType string `json:"mimeType"`
		Data     string `json:"data"`
	} `json:"inlineData"`
}

// toolResponseFiles are the files in a Gemini CLI tool result. Audio and video
// are left out: TrustGuard has no Control that reads them.
func toolResponseFiles(in hookInput) []toolFile {
	var res struct {
		LLMContent json.RawMessage `json:"llmContent"`
	}
	if json.Unmarshal(in.ToolResponse, &res) != nil {
		return nil
	}
	var parts []json.RawMessage
	if json.Unmarshal(res.LLMContent, &parts) != nil {
		parts = []json.RawMessage{res.LLMContent}
	}
	var files []toolFile
	for _, raw := range parts {
		var part inlinePart
		if json.Unmarshal(raw, &part) != nil || part.InlineData == nil || part.InlineData.Data == "" {
			continue
		}
		contentType, _, err := mime.ParseMediaType(part.InlineData.MIMEType)
		if err != nil {
			contentType = "application/octet-stream"
		}
		if strings.HasPrefix(contentType, "audio/") || strings.HasPrefix(contentType, "video/") {
			continue
		}
		files = append(files, toolFile{contentType: contentType, data: part.InlineData.Data})
	}
	for i := range files {
		files[i].name = toolFileName(in, files[i].contentType, i, len(files))
	}
	return files
}

// toolFileName is the name of the file the tool was asked to read, without its
// folder, or a generic one when the result cannot be matched to one file.
func toolFileName(in hookInput, contentType string, index, total int) string {
	var args struct {
		FilePath string `json:"file_path"`
	}
	if total == 1 && json.Unmarshal(in.ToolInput, &args) == nil && args.FilePath != "" {
		return path.Base(filepath.ToSlash(args.FilePath))
	}
	_, subtype, _ := strings.Cut(contentType, "/")
	return fmt.Sprintf("file-%d.%s", index+1, subtype)
}

func filesSize(files []toolFile) int {
	size := 0
	for _, f := range files {
		size += base64.StdEncoding.DecodedLen(len(f.data))
	}
	return size
}

// filesRequest evaluates the files of a tool result as attachments, which
// TrustGuard only takes with an LLM message. They go as input: it is what the
// model is about to read. Being an LLM message, it is not one more MCP call.
func filesRequest(base EvaluateRequest, files []toolFile) EvaluateRequest {
	names := make([]string, len(files))
	attachments := make([]any, len(files))
	for i, f := range files {
		names[i] = fmt.Sprintf("%s (%s)", f.name, f.contentType)
		attachments[i] = map[string]any{"filename": f.name, "content_type": f.contentType, "data": f.data}
	}
	base.Direction = "input"
	base.Protocol = "llm"
	base.Payload = map[string]any{
		"messages":    []any{map[string]any{"role": "user", "content": "Reading a file: " + strings.Join(names, ", ")}},
		"attachments": attachments,
	}
	return base
}
