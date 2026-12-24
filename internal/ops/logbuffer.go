package ops

import (
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	DefaultLogBufferCapacity = 2000
	DefaultLogLines          = 200
	MaxLogLines              = 2000
	maxPartialLineBytes      = 16 * 1024
	maxTailReadBytes         = 2 * 1024 * 1024
)

// LogBuffer is a thread-safe fixed-capacity in-memory ring buffer implementing io.Writer.
// It spawns zero background goroutines.
type LogBuffer struct {
	mu       sync.Mutex
	capacity int
	entries  []protocol.AgentLogEntry
	raw      []string
	start    int
	count    int
	partial  string
}

// NewLogBuffer creates a ring buffer retaining up to capacity lines (defaults to 2000).
func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = DefaultLogBufferCapacity
	}
	return &LogBuffer{
		capacity: capacity,
		entries:  make([]protocol.AgentLogEntry, capacity),
		raw:      make([]string, capacity),
	}
}

// Write splits incoming log bytes into lines and appends each complete line to the ring buffer.
// It never returns an error so wrapping os.Stderr via io.MultiWriter cannot disrupt logging.
func (b *LogBuffer) Write(p []byte) (int, error) {
	if b == nil || len(p) == 0 {
		return len(p), nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	data := b.partial + string(p)
	b.partial = ""

	for {
		idx := strings.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(data[:idx], "\r")
		data = data[idx+1:]
		if strings.TrimSpace(line) != "" {
			b.appendLocked(parseLogLine(line), line)
		}
	}

	if len(data) > 0 {
		if len(data) >= maxPartialLineBytes {
			trimmed := strings.TrimRight(data, "\r")
			if strings.TrimSpace(trimmed) != "" {
				b.appendLocked(parseLogLine(trimmed), trimmed)
			}
		} else {
			b.partial = data
		}
	}
	return len(p), nil
}

// AppendLine parses and stores a single log line immediately.
func (b *LogBuffer) AppendLine(line string) {
	if b == nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return
	}
	b.mu.Lock()
	b.appendLocked(parseLogLine(line), line)
	b.mu.Unlock()
}

// Append stores a structured log entry and its raw representation.
func (b *LogBuffer) Append(entry protocol.AgentLogEntry, rawLine string) {
	if b == nil {
		return
	}
	if entry.Time == "" {
		entry.Time = time.Now().UTC().Format(time.RFC3339)
	}
	if entry.Level == "" {
		entry.Level = "INFO"
	} else {
		entry.Level = strings.ToUpper(entry.Level)
	}
	if entry.Source == "" {
		entry.Source = "agent"
	}
	b.mu.Lock()
	b.appendLocked(entry, rawLine)
	b.mu.Unlock()
}

func (b *LogBuffer) appendLocked(entry protocol.AgentLogEntry, rawLine string) {
	if b.count < b.capacity {
		pos := (b.start + b.count) % b.capacity
		b.entries[pos] = entry
		b.raw[pos] = rawLine
		b.count++
		return
	}
	b.entries[b.start] = entry
	b.raw[b.start] = rawLine
	b.start = (b.start + 1) % b.capacity
}

// Query returns up to req.Lines (default 200, max 2000) most recent log entries matching
// optional case-insensitive Level and Query substring filters, in chronological order.
func (b *LogBuffer) Query(req protocol.AgentLogsPayload) protocol.AgentLogsResultPayload {
	if b == nil {
		return protocol.AgentLogsResultPayload{
			OK:       true,
			Lines:    []protocol.AgentLogEntry{},
			RawLines: []string{},
		}
	}

	b.mu.Lock()
	entries := make([]protocol.AgentLogEntry, 0, b.count+1)
	rawLines := make([]string, 0, b.count+1)
	for i := 0; i < b.count; i++ {
		idx := (b.start + i) % b.capacity
		entries = append(entries, b.entries[idx])
		rawLines = append(rawLines, b.raw[idx])
	}
	if partial := strings.TrimSpace(strings.TrimRight(b.partial, "\r")); partial != "" {
		entries = append(entries, parseLogLine(partial))
		rawLines = append(rawLines, partial)
	}
	b.mu.Unlock()

	return filterLogEntries(entries, rawLines, req)
}

// ReadLogFileTail reads up to the last 2 MiB of path without invoking any shell command
// and filters the parsed log lines using req.
func ReadLogFileTail(path string, req protocol.AgentLogsPayload) (protocol.AgentLogsResultPayload, error) {
	f, err := os.Open(path)
	if err != nil {
		return protocol.AgentLogsResultPayload{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return protocol.AgentLogsResultPayload{}, err
	}
	offset := int64(0)
	if info.Size() > maxTailReadBytes {
		offset = info.Size() - maxTailReadBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return protocol.AgentLogsResultPayload{}, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTailReadBytes))
	if err != nil {
		return protocol.AgentLogsResultPayload{}, err
	}
	text := string(data)
	// When starting mid-file, discard the likely truncated first line.
	if offset > 0 {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 {
			text = text[nl+1:]
		} else {
			text = ""
		}
	}

	rawSplit := strings.Split(text, "\n")
	entries := make([]protocol.AgentLogEntry, 0, len(rawSplit))
	rawLines := make([]string, 0, len(rawSplit))
	for _, line := range rawSplit {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		entries = append(entries, parseLogLine(line))
		rawLines = append(rawLines, line)
	}
	return filterLogEntries(entries, rawLines, req), nil
}

func filterLogEntries(entries []protocol.AgentLogEntry, rawLines []string, req protocol.AgentLogsPayload) protocol.AgentLogsResultPayload {
	limit := req.Lines
	if limit <= 0 {
		limit = DefaultLogLines
	}
	if limit > MaxLogLines {
		limit = MaxLogLines
	}
	levelFilter := strings.ToUpper(strings.TrimSpace(req.Level))
	if levelFilter == "ALL" {
		levelFilter = ""
	}
	queryFilter := strings.ToLower(strings.TrimSpace(req.Query))

	matchedEntries := make([]protocol.AgentLogEntry, 0)
	matchedRaw := make([]string, 0)
	for i, e := range entries {
		raw := rawLines[i]
		if levelFilter != "" && strings.ToUpper(e.Level) != levelFilter {
			continue
		}
		if queryFilter != "" {
			if !strings.Contains(strings.ToLower(raw), queryFilter) &&
				!strings.Contains(strings.ToLower(e.Msg), queryFilter) &&
				!strings.Contains(strings.ToLower(e.Source), queryFilter) {
				continue
			}
		}
		matchedEntries = append(matchedEntries, e)
		matchedRaw = append(matchedRaw, raw)
	}

	if len(matchedEntries) > limit {
		start := len(matchedEntries) - limit
		matchedEntries = matchedEntries[start:]
		matchedRaw = matchedRaw[start:]
	}
	return protocol.AgentLogsResultPayload{
		OK:       true,
		Lines:    matchedEntries,
		RawLines: matchedRaw,
	}
}

func parseLogLine(raw string) protocol.AgentLogEntry {
	msg := strings.TrimSpace(raw)
	ts := time.Now().UTC().Format(time.RFC3339)

	// Standard Go log prefix: "2006/01/02 15:04:05 ..." (with optional fractional seconds).
	if len(msg) >= 19 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' && msg[13] == ':' && msg[16] == ':' {
		end := strings.IndexByte(msg[19:], ' ')
		token := msg
		rest := ""
		if end >= 0 {
			token = msg[:19+end]
			rest = strings.TrimSpace(msg[19+end+1:])
		}
		for _, layout := range []string{"2006/01/02 15:04:05.999999999", "2006/01/02 15:04:05"} {
			if parsed, err := time.ParseInLocation(layout, token, time.Local); err == nil {
				ts = parsed.UTC().Format(time.RFC3339)
				if rest != "" {
					msg = rest
				}
				break
			}
		}
	} else if sp := strings.IndexByte(msg, ' '); sp > 0 {
		first := msg[:sp]
		if parsed, err := time.Parse(time.RFC3339Nano, first); err == nil {
			ts = parsed.UTC().Format(time.RFC3339)
			msg = strings.TrimSpace(msg[sp+1:])
		} else if parsed, err := time.Parse(time.RFC3339, first); err == nil {
			ts = parsed.UTC().Format(time.RFC3339)
			msg = strings.TrimSpace(msg[sp+1:])
		}
	}

	source := "agent"
	if after, ok := strings.CutPrefix(msg, "subseek-agent:"); ok {
		msg = strings.TrimSpace(after)
	}

	return protocol.AgentLogEntry{
		Time:   ts,
		Level:  detectLogLevel(msg),
		Source: source,
		Msg:    msg,
	}
}

func detectLogLevel(msg string) string {
	upper := strings.ToUpper(msg)
	switch {
	case strings.Contains(upper, "[ERROR]"),
		strings.Contains(upper, "[ERR]"),
		strings.Contains(upper, "LEVEL=ERROR"),
		strings.HasPrefix(upper, "ERROR:"),
		strings.HasPrefix(upper, "ERROR "),
		strings.HasPrefix(upper, "FATAL"),
		strings.HasPrefix(upper, "PANIC"):
		return "ERROR"
	case strings.Contains(upper, "[WARN]"),
		strings.Contains(upper, "[WARNING]"),
		strings.Contains(upper, "LEVEL=WARN"),
		strings.HasPrefix(upper, "WARN:"),
		strings.HasPrefix(upper, "WARN "),
		strings.HasPrefix(upper, "WARNING:"),
		strings.HasPrefix(upper, "WARNING "):
		return "WARN"
	case strings.Contains(upper, "[DEBUG]"),
		strings.Contains(upper, "LEVEL=DEBUG"),
		strings.HasPrefix(upper, "DEBUG:"),
		strings.HasPrefix(upper, "DEBUG "):
		return "DEBUG"
	case strings.Contains(upper, "[INFO]"),
		strings.Contains(upper, "LEVEL=INFO"),
		strings.HasPrefix(upper, "INFO:"),
		strings.HasPrefix(upper, "INFO "):
		return "INFO"
	}

	lower := strings.ToLower(msg)
	switch {
	case containsWord(lower, "fatal"), containsWord(lower, "panic"), containsWord(lower, "failed"), containsWord(lower, "error"):
		return "ERROR"
	case containsWord(lower, "warn"), containsWord(lower, "warning"):
		return "WARN"
	case containsWord(lower, "debug"):
		return "DEBUG"
	default:
		return "INFO"
	}
}

func containsWord(s, word string) bool {
	offset := 0
	for {
		idx := strings.Index(s[offset:], word)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(word)
		leftOK := start == 0 || !isAlphaNum(s[start-1])
		rightOK := end == len(s) || !isAlphaNum(s[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}
