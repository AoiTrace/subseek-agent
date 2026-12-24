package ops

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestLogBufferRingWrapFilterAndTruncate(t *testing.T) {
	lb := NewLogBuffer(5)

	// Write split across chunks without trailing newline until second write.
	if _, err := lb.Write([]byte("2026/12/24 15:00:01 subseek-agent: [INFO] line-1 ")); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.Write([]byte("started\n")); err != nil {
		t.Fatal(err)
	}
	lb.AppendLine("2026/12/24 15:00:02 subseek-agent: [WARN] slow peer alpha")
	lb.AppendLine("2026/12/24 15:00:03 subseek-agent: [ERROR] dial failed beta")
	lb.AppendLine("2026/12/24 15:00:04 subseek-agent: [DEBUG] heartbeat ok")
	lb.AppendLine("2026/12/24 15:00:05 subseek-agent: [INFO] sync complete alpha")
	// Overwrite oldest (line-1).
	lb.AppendLine("2026/12/24 15:00:06 subseek-agent: [ERROR] timeout alpha")

	all := lb.Query(protocol.AgentLogsPayload{})
	if !all.OK || len(all.Lines) != 5 || len(all.RawLines) != 5 {
		t.Fatalf("expected 5 wrapped lines, got %+v", all)
	}
	if strings.Contains(all.RawLines[0], "line-1") || !strings.Contains(all.RawLines[0], "slow peer alpha") {
		t.Fatalf("expected oldest retained line to be line-2, got %q", all.RawLines[0])
	}

	// Case-insensitive level filter.
	errs := lb.Query(protocol.AgentLogsPayload{Level: "error"})
	if len(errs.Lines) != 2 || errs.Lines[0].Level != "ERROR" || errs.Lines[1].Level != "ERROR" {
		t.Fatalf("expected 2 ERROR entries, got %+v", errs)
	}

	// Substring query filter + line truncation (most recent matching line kept).
	alphaLast := lb.Query(protocol.AgentLogsPayload{Query: "ALPHA", Lines: 1})
	if len(alphaLast.Lines) != 1 || !strings.Contains(alphaLast.Lines[0].Msg, "timeout alpha") {
		t.Fatalf("expected most recent alpha line, got %+v", alphaLast)
	}

	// Combined level + query filter.
	warnAlpha := lb.Query(protocol.AgentLogsPayload{Level: "WARN", Query: "peer"})
	if len(warnAlpha.Lines) != 1 || warnAlpha.Lines[0].Level != "WARN" {
		t.Fatalf("expected 1 WARN match, got %+v", warnAlpha)
	}

	// Limit defaults to 200 and caps at 2000.
	big := NewLogBuffer(0)
	for i := 0; i < 2200; i++ {
		big.AppendLine(fmt.Sprintf("2026/12/24 15:00:00 subseek-agent: [INFO] seq=%d", i))
	}
	defRes := big.Query(protocol.AgentLogsPayload{Lines: 0})
	if len(defRes.Lines) != DefaultLogLines {
		t.Fatalf("expected default %d lines, got %d", DefaultLogLines, len(defRes.Lines))
	}
	maxRes := big.Query(protocol.AgentLogsPayload{Lines: 9999})
	if len(maxRes.Lines) != MaxLogLines || !strings.Contains(maxRes.Lines[0].Msg, "seq=200") || !strings.Contains(maxRes.Lines[MaxLogLines-1].Msg, "seq=2199") {
		t.Fatalf("expected capped %d lines [200..2199], got len=%d first=%+v last=%+v", MaxLogLines, len(maxRes.Lines), maxRes.Lines[0], maxRes.Lines[len(maxRes.Lines)-1])
	}
}

func TestLogBufferConcurrentRaceSafety(t *testing.T) {
	lb := NewLogBuffer(128)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _ = lb.Write([]byte(fmt.Sprintf("2026-12-24T15:00:00Z [INFO] worker=%d msg=%d\n", id, i)))
			}
		}(g)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = lb.Query(protocol.AgentLogsPayload{Lines: 20, Level: "info", Query: "worker"})
			}
		}()
	}
	wg.Wait()
	res := lb.Query(protocol.AgentLogsPayload{Lines: 200})
	if !res.OK || len(res.Lines) != 128 {
		t.Fatalf("expected 128 retained lines after concurrent writes, got len=%d", len(res.Lines))
	}
}

func TestReadLogFileTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	content := strings.Join([]string{
		"2026-12-24T15:00:01Z [INFO] boot ok",
		"2026-12-24T15:00:02Z [WARN] retry ws",
		"2026-12-24T15:00:03Z [ERROR] dns failed",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ReadLogFileTail(path, protocol.AgentLogsPayload{Lines: 10, Level: "warn"})
	if err != nil {
		t.Fatalf("ReadLogFileTail: %v", err)
	}
	if !res.OK || len(res.Lines) != 1 || !strings.Contains(res.Lines[0].Msg, "retry ws") {
		t.Fatalf("unexpected tail result: %+v", res)
	}
}
