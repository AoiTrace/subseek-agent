package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// T-02 / C3-03: Strict byte budget + never mutate ever_sent/frozen report + split large report.
func TestT02StrictByteBudgetAndFrozenSentReportNeverMutated(t *testing.T) {
	now := time.Now().UTC().Unix()
	qPath := filepath.Join(t.TempDir(), "checkpoint.json")

	cli, err := NewClient(ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      10,
		MaxPendingStatsBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}

	r1, err := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now - 20,
		WindowEnd:   now - 10,
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "u1@subseek", InboundTag: "vless-1x", UpBytes: 100}},
	})
	if err != nil {
		t.Fatalf("enqueue r1 failed: %v", err)
	}

	// Simulate WS first send: MUST mark EverSent=true, Frozen=true and persist.
	if err := cli.flushWSStats(func(protocol.Envelope) error { return nil }); err != nil {
		t.Fatalf("flushWSStats failed: %v", err)
	}

	// Subsequent traffic arriving under byte cap MUST NOT mutate r1 AND MUST NOT exceed MaxPendingStatsBytes!
	accepted := 0
	var rejectedCount int
	for i := 0; i < 10; i++ {
		_, eqErr := cli.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 10 + int64(i),
			WindowEnd:   now + int64(i),
			UserDeltas:  []protocol.UserTrafficDelta{{Email: "u2@subseek", InboundTag: "vless-1x", UpBytes: 50}},
		})
		if eqErr != nil {
			rejectedCount++
		} else {
			accepted++
		}
		if gotBytes := cli.PendingStatsBytes(); gotBytes > 512 {
			t.Fatalf("T-02 FAILED: PendingStatsBytes=%d exceeded MaxPendingStatsBytes=512", gotBytes)
		}
	}
	if rejectedCount == 0 {
		t.Fatal("T-02 FAILED: expected backpressure rejection once MaxPendingStatsBytes reached")
	}

	snap := cli.snapshotPendingStats()
	if snap[0].ReportID != r1.ReportID || len(snap[0].UserDeltas) != 1 || snap[0].UserDeltas[0].Email != "u1@subseek" || snap[0].UserDeltas[0].UpBytes != 100 {
		t.Fatalf("T-02 FAILED: frozen sent report r1 was mutated! got %+v", snap[0])
	}
	_ = accepted
}

// C3-01 & C3-02: Read-only disk error retains already-sampled report in memory (dirty=true)
// and blocks network send until persisted; when disk recovers, original ReportID is sent intact.
func TestC301C302DiskFailureRetainsReportAndBlocksSendUntilPersisted(t *testing.T) {
	now := time.Now().UTC().Unix()
	dir := t.TempDir()
	// Directory in place of file forces atomic rename failure deterministically even as root.
	badPath := filepath.Join(dir, "blocked-checkpoint")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}

	cli, err := NewClient(ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: badPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	r1, eqErr := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now - 10,
		WindowEnd:   now,
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice@subseek", UpBytes: 777}},
	})
	if eqErr == nil {
		t.Fatal("expected disk persistence error")
	}
	if cli.PendingStatsCount() != 1 {
		t.Fatalf("C3-02 FAILED: expected unsaved report retained in memory, got pending=%d", cli.PendingStatsCount())
	}

	// While checkpoint cannot be persisted, flushWSStats MUST NOT send the report over network
	// AND MUST return nil so local disk errors never kill the WS control session (CA1-C05).
	sent := 0
	if err := cli.flushWSStats(func(protocol.Envelope) error {
		sent++
		return nil
	}); err != nil || sent != 0 {
		t.Fatalf("expected flushWSStats non-fatal & blocked while checkpoint dirty & unwritable, got err=%v sent=%d", err, sent)
	}

	// Recover disk by removing the obstructing directory.
	if err := os.Remove(badPath); err != nil {
		t.Fatal(err)
	}
	var gotEnv protocol.Envelope
	if err := cli.flushWSStats(func(e protocol.Envelope) error {
		gotEnv = e
		sent++
		return nil
	}); err != nil {
		t.Fatalf("expected flushWSStats to persist and send after disk recovery, got %v", err)
	}
	if sent != 1 {
		t.Fatalf("expected exactly 1 report sent after recovery, got %d", sent)
	}
	sp, err := protocol.DecodePayload[protocol.StatsReportPayload](gotEnv)
	if err != nil || sp.ReportID != r1.ReportID || sp.UserDeltas[0].UpBytes != 777 {
		t.Fatalf("expected original ReportID %q and 777 bytes sent, got %+v err=%v", r1.ReportID, sp, err)
	}
	if _, err := os.Stat(badPath); err != nil {
		t.Fatalf("expected checkpoint file persisted after recovery, got %v", err)
	}
}

// R3-06: Pull response skips pending ratelimit.push commands whose Version <= applied RateLimits snapshot Version.
func TestR306PullConfigSkipsStalePendingRateLimitCommands(t *testing.T) {
	idOld, _ := protocol.GenerateNonce()
	idSame, _ := protocol.GenerateNonce()
	idNew, _ := protocol.GenerateNonce()
	cmdOld, _ := protocol.NewEnvelope(idOld, protocol.TypeRateLimitPush, 1, 1, "", protocol.RateLimitPushPayload{Version: 4})
	cmdSame, _ := protocol.NewEnvelope(idSame, protocol.TypeRateLimitPush, 1, 2, "", protocol.RateLimitPushPayload{Version: 5})
	cmdNew, _ := protocol.NewEnvelope(idNew, protocol.TypeRateLimitPush, 1, 3, "", protocol.RateLimitPushPayload{Version: 6})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/config" {
			resp := PullConfigResponse{
				UpToDate:        true,
				Version:         1,
				RateLimits:      &protocol.RateLimitPushPayload{Version: 5, ReplaceAll: true},
				PendingCommands: []protocol.Envelope{cmdOld, cmdSame, cmdNew},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var seen []int64
	cli, err := NewClient(ClientConfig{
		ServerID:  1,
		Token:     "tok",
		Secret:    "sec",
		Mode:      "pull",
		MasterURL: srv.URL,
		Handler: func(_ context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			if env.Type == protocol.TypeRateLimitPush {
				p, _ := protocol.DecodePayload[protocol.RateLimitPushPayload](env)
				mu.Lock()
				seen = append(seen, p.Version)
				mu.Unlock()
				rep, _ := protocol.NewEnvelope("r", protocol.TypeRateLimitAck, 1, 1, env.ID, protocol.RateLimitAckPayload{OK: true, Version: p.Version})
				return &rep, nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != 5 || seen[1] != 6 {
		t.Fatalf("R3-06 FAILED: expected only ratelimit versions [5, 6] applied, got %v", seen)
	}
	_ = errors.New
	_ = strings.Contains
}

func TestT02SingleReportSplitUnderMaxSingleReportBytes(t *testing.T) {
	now := time.Now().UTC().Unix()
	cli, err := NewClient(ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		MaxPendingStats:      64,
		MaxPendingStatsBytes: 16 * 1024,
		MaxSingleReportBytes: 400,
	})
	if err != nil {
		t.Fatal(err)
	}

	var users []protocol.UserTrafficDelta
	for i := 0; i < 20; i++ {
		users = append(users, protocol.UserTrafficDelta{
			Email:      "user-split-test@subseek.example",
			InboundTag: "vless-1x",
			UpBytes:    int64(100 + i),
		})
	}
	_, rem, err := cli.CommitStatsCheckpoint(&protocol.StatsReportPayload{
		WindowStart: now - 10,
		WindowEnd:   now,
		UserDeltas:  users,
		NICDelta:    protocol.NICDelta{Rx: 50, Tx: 60},
	}, nil)
	if err != nil || rem != nil {
		t.Fatalf("expected full split accepted, got rem=%+v err=%v", rem, err)
	}
	snap := cli.snapshotPendingStats()
	if len(snap) < 2 {
		t.Fatalf("expected large report split into multiple chunks, got len=%d", len(snap))
	}
	seenIDs := make(map[string]bool)
	var totalUp, totalRx, totalTx int64
	for _, rep := range snap {
		if seenIDs[rep.ReportID] {
			t.Fatalf("duplicate ReportID %q across split chunks", rep.ReportID)
		}
		seenIDs[rep.ReportID] = true
		if sz := statsReportByteSize(rep); sz > 400 {
			t.Fatalf("chunk %s exceeded MaxSingleReportBytes=400: size=%d", rep.ReportID, sz)
		}
		for _, u := range rep.UserDeltas {
			totalUp += u.UpBytes
		}
		totalRx += rep.NICDelta.Rx
		totalTx += rep.NICDelta.Tx
	}
	// Sum of 100..119 = 2190; NICDelta must NOT be duplicated.
	if totalUp != 2190 || totalRx != 50 || totalTx != 60 {
		t.Fatalf("conservation mismatch after split: up=%d rx=%d tx=%d", totalUp, totalRx, totalTx)
	}
}

func TestC301UnifiedCheckpointMigratesLegacyArrayJSON(t *testing.T) {
	qPath := filepath.Join(t.TempDir(), "legacy-queue.json")
	legacy := []*protocol.StatsReportPayload{{
		ReportID:    "legacy-1",
		WindowStart: time.Now().UTC().Unix() - 30,
		WindowEnd:   time.Now().UTC().Unix(),
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 555}},
	}}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(qPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cli, err := NewClient(ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cli.PendingStatsCount() != 1 {
		t.Fatalf("expected legacy report loaded, got %d", cli.PendingStatsCount())
	}
	// File should now be upgraded to unified TelemetryCheckpoint JSON object.
	migratedRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck TelemetryCheckpoint
	if err := json.Unmarshal(migratedRaw, &ck); err != nil || ck.Version != 1 || len(ck.Items) != 1 || ck.Items[0].Report.ReportID != "legacy-1" {
		t.Fatalf("expected migrated v1 checkpoint on disk, got %s err=%v", migratedRaw, err)
	}
}

func TestC304MergeStatsKeepsDistinctForwardRevisionsSeparate(t *testing.T) {
	dst := &protocol.StatsReportPayload{
		ForwardDeltas: []protocol.ForwardTrafficDelta{
			{RuleID: "r1", Revision: 1, UserPackageID: 10, UpBytes: 1000},
		},
	}
	src := &protocol.StatsReportPayload{
		ForwardDeltas: []protocol.ForwardTrafficDelta{
			{RuleID: "r1", Revision: 2, UserPackageID: 10, UpBytes: 2000},
		},
	}
	mergeStatsPayload(dst, src)
	if len(dst.ForwardDeltas) != 2 {
		t.Fatalf("C3-04 FAILED: distinct revisions of same RuleID were merged together: %+v", dst.ForwardDeltas)
	}
	if dst.ForwardDeltas[0].Revision != 1 || dst.ForwardDeltas[0].UpBytes != 1000 ||
		dst.ForwardDeltas[1].Revision != 2 || dst.ForwardDeltas[1].UpBytes != 2000 {
		t.Fatalf("unexpected merged ForwardDeltas: %+v", dst.ForwardDeltas)
	}
}
