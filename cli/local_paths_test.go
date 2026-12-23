package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Paths of Gemini CLI's and Antigravity's own files name the person's home folder and nothing reads them.
func TestLocalPathsAreNotSent(t *testing.T) {
	attrs := hookAttributes(json.RawMessage(`{"hook_event_name":"AfterTool","cwd":"/srv/app","workspacePaths":["/srv/app"],"toolCall":{"name":"run_command"},
		"transcript_path":"/Users/maria/x.jsonl","transcriptPath":"/Users/maria/y.jsonl","artifactDirectoryPath":"/Users/maria/z"}`))
	raw, _ := json.Marshal(attrs)
	if strings.Contains(string(raw), "maria") {
		t.Fatalf("a local path is sent: %s", raw)
	}
	for _, field := range []string{"cwd", "workspacePaths", "toolCall"} {
		if attrs[field] == nil {
			t.Fatalf("%s is missing: %s", field, raw)
		}
	}
}
