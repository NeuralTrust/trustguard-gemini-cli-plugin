package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	// maxChunks and chunkParallel let every chunk take the default timeout_ms
	// and still finish within the time a hook has for tool output.
	maxChunks     = 16
	chunkParallel = 4
	// chunkOverlap holds an RSA-4096 private key in PEM (3.3 KB), so a value
	// that crosses a cut is whole in one of the two chunks.
	chunkOverlap = 4 << 10
)

// chunkEventFields identify a hook event: Antigravity's fields, then Gemini CLI's,
// then what the plugin adds.
var chunkEventFields = []string{
	"conversationId", "rootConversationId", "stepIdx", "invocationNum", "toolCall",
	"hook_event_name", "timestamp", "tool_name", "mcp_context",
	"plugin_version", "ci",
}

var errTooLarge = errors.New("too large to check whole")

// textChunk is a piece of a tool's output and where it starts.
type textChunk struct {
	start int
	text  string
}

// splitChunks cuts text into at most maxChunks overlapping pieces of up to size
// bytes, at a line start when there is one near. rest is what they leave out.
func splitChunks(text string, size int) (chunks []textChunk, rest string) {
	return splitUpTo(text, size, maxChunks)
}

// splitUpTo is splitChunks with another maximum of pieces.
func splitUpTo(text string, size, most int) (chunks []textChunk, rest string) {
	overlap := min(chunkOverlap, size/8)
	start := 0
	for len(chunks) < most {
		end := runeStart(text, start+size)
		if end <= start {
			_, n := utf8.DecodeRuneInString(text[start:])
			end = start + n
		}
		chunks = append(chunks, textChunk{start, text[start:end]})
		if end == len(text) {
			return chunks, ""
		}
		next := runeStart(text, end-overlap)
		if i := strings.LastIndexByte(text[max(next-overlap, 0):next], '\n'); i >= 0 {
			next = max(next-overlap, 0) + i + 1
		}
		if next <= start {
			next = end
		}
		start = next
	}
	last := chunks[len(chunks)-1]
	return chunks, text[last.start+len(last.text):]
}

// runeStart is the last rune boundary of s at or before n.
func runeStart(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return max(n, 0)
}

// stitchChunks joins the masked chunks into the whole text. Neighbours are
// joined at a point of their overlap after everything the first one masked and
// before everything the second one did, so neither mask is lost and no text is
// repeated. It reports false when an overlap has no such point.
func stitchChunks(chunks []textChunk, masked []string, rest string) (string, bool) {
	var out strings.Builder
	from := 0
	for i := range chunks {
		if i == len(chunks)-1 {
			out.WriteString(masked[i][from:])
			break
		}
		cur, next := chunks[i], chunks[i+1]
		overlap := cur.start + len(cur.text) - next.start
		clearHead := min(commonPrefix(next.text, masked[i+1]), overlap)
		clearTail := min(commonSuffix(cur.text, masked[i]), overlap)
		join := runeStart(next.text, clearHead)
		to := len(masked[i]) - (overlap - join)
		if join < overlap-clearTail || to < from {
			return "", false
		}
		out.WriteString(masked[i][from:to])
		from = join
	}
	out.WriteString(rest)
	return out.String(), true
}

func commonPrefix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func commonSuffix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	return n
}

// evaluateChunks evaluates an output over max_content_bytes piece by piece and
// answers for the whole. A blocked piece blocks it. A piece that could not be
// evaluated applies fail_mode, and what the others found still counts. failure,
// the error Gemini CLI gives next to the output, goes in pieces of its own: those
// the output leaves unused and one more, so it takes none of its room. Gemini CLI
// replaces no result, so a joined text goes without it.
func evaluateChunks(ctx context.Context, cfg Config, in hookInput, base EvaluateRequest, text, failure string) hookOutput {
	chunks, rest := splitChunks(text, cfg.MaxContentBytes)
	outputs, left := len(chunks), len(rest)
	if failure != "" {
		pieces, over := splitUpTo(failure, cfg.MaxContentBytes, maxChunks+1-outputs)
		left += len(over)
		chunks = append(chunks, pieces...)
	}
	closed := cfg.FailMode == "closed" && enforcesFailClosed(in)
	if left > 0 {
		err := fmt.Errorf("%w: %d bytes of tool output, %d left out", errTooLarge, len(text)+len(failure), left)
		if closed {
			return failModeOutput(cfg, in, err)
		}
		logf("evaluate incomplete (%s): %v", in.HookEventName, err)
	}

	verdicts, errs := runChunks(ctx, cfg, in, base, chunks, closed)
	merged := verdict{permission: permissionAllow}
	masked := make([]string, len(chunks))
	readable := true
	var failed error
	noKey := 0
	for i, v := range verdicts {
		masked[i] = chunks[i].text
		if errs[i] != nil {
			if errors.Is(errs[i], errNoKey) {
				noKey++
			}
			if failed == nil || errors.Is(failed, context.Canceled) {
				failed = errs[i]
			}
			continue
		}
		if v.fromTransform {
			var ok bool
			masked[i], ok = maskedToolResult(v.transformed)
			readable = readable && ok
		}
		if in.HookEventName == "AfterTool" && !v.fromTransform && v.permission == permissionAsk {
			// Gemini CLI has no confirmation for a result: a gate's ask is ignored.
			continue
		}
		merged = strongerVerdict(merged, v)
	}
	if noKey == len(chunks) {
		return noKeyOutput(cfg, in)
	}
	if !isBlock(merged) && failed != nil {
		if closed {
			return failModeOutput(cfg, in, failed)
		}
		logf("evaluate incomplete (%s): %v", in.HookEventName, failed)
	}
	if merged.fromTransform {
		merged.transformed = nil
		if whole, ok := stitchChunks(chunks[:outputs], masked[:outputs], rest); ok && readable {
			merged.transformed = toolResultPayload([]string{whole}, false)
		}
	}
	return toHookOutput(cfg, in, merged)
}

// runChunks evaluates the chunks a few at a time. It stops early on a block,
// and on a failure when stopOnError is set.
func runChunks(ctx context.Context, cfg Config, in hookInput, base EvaluateRequest, chunks []textChunk, stopOnError bool) ([]verdict, []error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := newGuardClient(cfg, brokerHook(in))
	verdicts, errs := make([]verdict, len(chunks)), make([]error, len(chunks))
	next := make(chan int)
	var wg sync.WaitGroup
	// An error beside the most chunks there can be gets a worker more, not a round more.
	for range min(chunkParallel+(len(chunks)-1)/maxChunks, len(chunks)) {
		wg.Go(func() {
			for i := range next {
				res, err := client.Evaluate(ctx, chunkRequest(base, in, chunks[i].text, i+1, len(chunks)))
				if err != nil {
					errs[i] = fmt.Errorf("chunk %d of %d: %w", i+1, len(chunks), err)
					// Without a broker or a key every chunk has to say so, or
					// it would look like the ones cancelled here.
					if stopOnError && !errors.Is(err, errNoKey) {
						cancel()
					}
					continue
				}
				verdicts[i] = applyVerdict(cfg, res)
				if isBlock(verdicts[i]) || (verdicts[i].fromTransform && in.HookEventName != "PostToolUse") {
					cancel()
				}
			}
		})
	}
	for i := range chunks {
		next <- i
	}
	close(next)
	wg.Wait()
	return verdicts, errs
}

// chunkRequest is base for one chunk. It carries the fields that identify the
// event, so the chunks can be told to belong together and each request stays
// within the size TrustGuard and the TrustSensor broker accept.
func chunkRequest(base EvaluateRequest, in hookInput, text string, index, total int) EvaluateRequest {
	whole, _ := base.Payload["result"].(map[string]any)
	failed, _ := whole["isError"].(bool)
	attrs := make(map[string]any, len(base.Attributes))
	for k, v := range base.Attributes {
		attrs[k] = v
	}
	event, _ := base.Attributes[attributeKey(in)].(map[string]any)
	id := map[string]any{"chunk": map[string]any{"index": index, "total": total}}
	for _, key := range chunkEventFields {
		if v, ok := event[key]; ok {
			id[key] = v
		}
	}
	attrs[attributeKey(in)] = id
	base.Attributes = attrs
	base.Payload = toolResultPayload([]string{text}, failed)
	return base
}

// strongerVerdict keeps the stricter of two chunks' verdicts, and that one of
// them masked something.
func strongerVerdict(a, b verdict) verdict {
	out := a
	if verdictRank(b) > verdictRank(a) {
		out = b
	}
	if (a.permission == permissionAsk || b.permission == permissionAsk) && out.permission != permissionDeny {
		out.permission = permissionAsk
	}
	return out
}

func verdictRank(v verdict) int {
	switch {
	case isBlock(v):
		return 3
	case v.fromTransform:
		return 2
	case v.permission == permissionAsk:
		return 1
	default:
		return 0
	}
}
