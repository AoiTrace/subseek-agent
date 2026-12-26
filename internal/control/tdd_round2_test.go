package control

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

// M1: When a single report is split into >=2 chunks, the first chunk MUST be Frozen=true
// even when its serialized byte size is strictly below MaxSingleReportBytes, so later
// traffic cannot be merged back into chunk 0.
func TestM1SplitFirstChunkFrozenEvenBelowMaxSingle(t *testing.T) {
	now := time.Now().UTC().Unix()
	cli, err := NewClient(ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		MaxPendingStats:      1,
		MaxPendingStatsBytes: 1024,
		MaxSingleReportBytes: 400,
	})
	if err != nil {
		t.Fatal(err)
	}

	var users []protocol.UserTrafficDelta
	for i := 0; i < 6; i++ {
		users = append(users, protocol.UserTrafficDelta{
			Email:      fmt.Sprintf("user%d@subseek.example", i),
			InboundTag: "vless-1x",
			UpBytes:    int64(100 + i),
		})
	}
	_, rem, _ := cli.CommitStatsCheckpoint(&protocol.StatsReportPayload{
		WindowStart: now - 10,
		WindowEnd:   now,
		UserDeltas:  users,
	}, nil)
	if rem == nil {
		t.Fatal("expected split tail rejected under MaxPendingStats=1")
	}

	cli.statsMu.Lock()
	if len(cli.pendingItems) != 1 {
		cli.statsMu.Unlock()
		t.Fatalf("expected 1 queued chunk, got %d", len(cli.pendingItems))
	}
	first := cli.pendingItems[0]
	firstSize := statsReportByteSize(first.Report)
	firstUsers := len(first.Report.UserDeltas)
	cli.statsMu.Unlock()

	if firstSize >= 400 {
		t.Fatalf("test setup invariant violated: chunk 0 size=%d must be < MaxSingleReportBytes=400", firstSize)
	}
	if !first.Frozen {
		t.Fatalf("M1 FAILED: split chunk 0 (size=%d < 400) MUST be marked Frozen=true", firstSize)
	}

	// Attempt to enqueue a tiny report that would easily fit into chunk 0 if unfrozen.
	_, eqErr := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now,
		WindowEnd:   now + 1,
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "x@a", UpBytes: 1}},
	})
	if eqErr == nil {
		t.Fatal("M1 FAILED: tiny report must NOT merge into frozen split chunk 0")
	}
	snap := cli.snapshotPendingStats()
	if len(snap[0].UserDeltas) != firstUsers {
		t.Fatalf("M1 FAILED: frozen split chunk 0 was mutated: got %d users want %d", len(snap[0].UserDeltas), firstUsers)
	}
}

// CA1-C06 / R4-02: Oversized single entry is progressively slimmed (OnlineIPDetails cleared,
// OnlineIPs capped 64 -> 16 -> 0) so it fits within MaxPendingStatsBytes without any
// over-budget bypass; an impossibly tiny budget returns ErrStatsQueueFull cleanly.
func TestCA1C06EmptyQueueForwardProgressAndSlimming(t *testing.T) {
	now := time.Now().UTC().Unix()

	t.Run("empty-queue-admits-single-oversized-entry-as-frozen", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			MaxPendingStats:      10,
			MaxPendingStatsBytes: 360,
			MaxSingleReportBytes: 360,
		})
		if err != nil {
			t.Fatal(err)
		}

		ips := make([]string, 20)
		for i := range ips {
			ips[i] = fmt.Sprintf("203.0.113.%d", i+1)
		}
		rep := &protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:      "heavy-user@subseek.example",
				InboundTag: "vless-1x",
				UpBytes:    999,
				OnlineIPs:  ips,
			}},
		}
		if statsReportByteSize(rep) <= 360 {
			t.Fatalf("test setup invariant: report size=%d must exceed budget 360", statsReportByteSize(rep))
		}

		if err := cli.StageAndCommitStats(rep, nil, false); err != nil {
			t.Fatalf("CA1-C06 FAILED: slimmed single entry failed to fit within 360B budget: %v", err)
		}
		cli.statsMu.Lock()
		gotCount := len(cli.pendingItems)
		frozen := gotCount == 1 && cli.pendingItems[0].Frozen
		ckSize := checkpointEncodedSize(cli.pendingItems, cli.stagedReport, cli.externalBaseline)
		cli.statsMu.Unlock()
		if gotCount != 1 || !frozen {
			t.Fatalf("CA1-C06 FAILED: expected 1 frozen admitted entry on empty queue, got count=%d frozen=%v", gotCount, frozen)
		}
		if ckSize > 360 {
			t.Fatalf("R4-02 FAILED: admitted checkpoint size=%d exceeded strict budget 360", ckSize)
		}

		// A second entry arriving while the slimmed entry occupies the queue MUST stay out (no piling on).
		_ = cli.StageAndCommitStats(&protocol.StatsReportPayload{
			WindowStart: now,
			WindowEnd:   now + 5,
			UserDeltas:  []protocol.UserTrafficDelta{{Email: "second@subseek.example", UpBytes: 111}},
		}, nil, false)
		if cli.PendingStatsCount() != 1 {
			t.Fatalf("expected second entry held back while oversized entry awaits ACK, got pending=%d", cli.PendingStatsCount())
		}

		// Impossibly tiny budget (smaller than minimal core billing record) MUST reject without bypassing.
		tinyCli, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			MaxPendingStats:      10,
			MaxPendingStatsBytes: 128,
			MaxSingleReportBytes: 128,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := tinyCli.StageAndCommitStats(rep, nil, false); err == nil {
			t.Fatal("R4-02 FAILED: empty queue bypassed 128B budget for oversized minimal entry")
		}
		if tinyCli.PendingStatsCount() != 0 {
			t.Fatalf("R4-02 FAILED: expected 0 items under impossible 128B budget, got %d", tinyCli.PendingStatsCount())
		}
	})

	t.Run("oversized-single-entry-slims-details-and-caps-ips-at-64", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			MaxPendingStatsBytes: 16 * 1024 * 1024,
			MaxSingleReportBytes: 2048,
		})
		if err != nil {
			t.Fatal(err)
		}

		const nIPs = 200
		ips := make([]string, nIPs)
		details := make([]protocol.OnlineIPInfo, nIPs)
		for i := 0; i < nIPs; i++ {
			ip := fmt.Sprintf("2001:db8::%x", i+1)
			ips[i] = ip
			details[i] = protocol.OnlineIPInfo{IP: ip, ConnCount: 1, FirstSeenAt: now}
		}
		fwdIPs := make([]string, 150)
		for i := range fwdIPs {
			fwdIPs[i] = fmt.Sprintf("198.51.100.%d", i+1)
		}
		rep := &protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:           "huge@subseek.example",
				InboundTag:      "vless-1x",
				UpBytes:         12345,
				OnlineIPs:       ips,
				OnlineIPDetails: details,
			}},
		}
		if err := cli.StageAndCommitStats(rep, nil, false); err != nil {
			t.Fatalf("expected oversized entry slimmed and admitted, got %v", err)
		}
		snap := cli.snapshotPendingStats()
		if len(snap) != 1 {
			t.Fatalf("expected 1 slimmed entry, got %d", len(snap))
		}
		u := snap[0].UserDeltas[0]
		if len(u.OnlineIPDetails) != 0 {
			t.Fatalf("expected OnlineIPDetails cleared on slimming, got len=%d", len(u.OnlineIPDetails))
		}
		if len(u.OnlineIPs) != 64 {
			t.Fatalf("expected OnlineIPs truncated to 64, got len=%d", len(u.OnlineIPs))
		}
		if sz := statsReportByteSize(snap[0]); sz >= 2048 {
			t.Fatalf("expected slimmed report < 2048, got %d", sz)
		}

		// Also verify forward ClientIPs truncation when single forward entry exceeds maxSingle.
		fwdRep := &protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			ForwardDeltas: []protocol.ForwardTrafficDelta{{
				RuleID:    "r-huge",
				UpBytes:   54321,
				ClientIPs: fwdIPs,
			}},
		}
		if err := cli.StageAndCommitStats(fwdRep, nil, false); err != nil {
			t.Fatalf("expected oversized forward entry slimmed and admitted, got %v", err)
		}
		snap2 := cli.snapshotPendingStats()
		if len(snap2) != 2 || len(snap2[1].ForwardDeltas) != 1 || len(snap2[1].ForwardDeltas[0].ClientIPs) != 64 {
			t.Fatalf("expected forward ClientIPs truncated to 64, got %+v", snap2)
		}
	})
}

// CA1-C05: Local checkpoint persistence failure in flushWSStats MUST NOT kill the WebSocket
// control session, MUST NOT transmit unpersisted frames, and MUST roll back transient EverSent/Frozen/inFlight state.
func TestCA1C05FlushWSStatsDiskErrorKeepsSessionAlive(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "blocked-checkpoint")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("unit-rollback-on-frozen-save-failure", func(t *testing.T) {
		goodPath := filepath.Join(dir, "ok.json")
		cli, err := NewClient(ClientConfig{
			ServerID:       1,
			Token:          "t",
			Secret:         "s",
			Mode:           "ws",
			MasterURL:      "http://127.0.0.1:1",
			StatsQueuePath: goodPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Unix()
		if _, err := cli.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 500}},
		}); err != nil {
			t.Fatal(err)
		}

		// Replace goodPath with a directory so the pre-send EverSent/Frozen save fails!
		if err := os.Remove(goodPath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(goodPath, 0o700); err != nil {
			t.Fatal(err)
		}
		sent := 0
		if err := cli.flushWSStats(func(protocol.Envelope) error {
			sent++
			return nil
		}); err != nil {
			t.Fatalf("CA1-C05 FAILED: flushWSStats must return nil on local disk error, got %v", err)
		}
		if sent != 0 {
			t.Fatalf("expected 0 unpersisted frames transmitted, got %d", sent)
		}
		cli.statsMu.Lock()
		ev := cli.pendingItems[0].EverSent
		fr := cli.pendingItems[0].Frozen
		infLen := len(cli.inFlight)
		cli.statsMu.Unlock()
		if ev || fr || infLen != 0 {
			t.Fatalf("expected EverSent/Frozen/inFlight rolled back after failed save, got everSent=%v frozen=%v inFlight=%d", ev, fr, infLen)
		}
	})

	t.Run("ws-session-stays-online-and-handles-commands", func(t *testing.T) {
		upgrader := websocket.Upgrader{}
		var sessCount atomic.Int32
		var serverWriteMu sync.Mutex
		var mu sync.Mutex
		var statsRecv []string
		cmdReplyCh := make(chan string, 1)
		serverConnCh := make(chan *websocket.Conn, 1)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			sessCount.Add(1)
			select {
			case serverConnCh <- conn:
			default:
			}
			for {
				var env protocol.Envelope
				if err := conn.ReadJSON(&env); err != nil {
					return
				}
				switch env.Type {
				case protocol.TypeAgentRegister:
					ack, _ := protocol.NewEnvelope("ack", protocol.TypeAgentRegisterAck, 1, 1, env.ID, protocol.AgentRegisterAckPayload{ServerID: 1, Role: protocol.RoleFull})
					serverWriteMu.Lock()
					_ = conn.WriteJSON(ack)
					serverWriteMu.Unlock()
				case protocol.TypeAgentLogsResult:
					cmdReplyCh <- env.ReplyTo
				case protocol.TypeStatsReport:
					sp, _ := protocol.DecodePayload[protocol.StatsReportPayload](env)
					mu.Lock()
					statsRecv = append(statsRecv, sp.ReportID)
					mu.Unlock()
					ack, _ := protocol.NewEnvelope("sack", protocol.TypeStatsReportAck, 1, 2, env.ID, protocol.StatsReportAckPayload{ReportID: sp.ReportID, OK: true})
					serverWriteMu.Lock()
					_ = conn.WriteJSON(ack)
					serverWriteMu.Unlock()
				}
			}
		}))
		defer srv.Close()

		var errMu sync.Mutex
		var logged []string
		cli, err := NewClient(ClientConfig{
			ServerID:          1,
			Token:             "tok",
			Secret:            "sec",
			Mode:              "ws",
			MasterURL:         srv.URL,
			StatsQueuePath:    badPath,
			HeartbeatInterval: 5 * time.Second,
			StatsInterval:     5 * time.Second,
			StatsAckTimeout:   80 * time.Millisecond,
			Handler: func(_ context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
				if env.Type == protocol.TypeAgentLogs {
					rep, _ := protocol.NewEnvelope("logres", protocol.TypeAgentLogsResult, 1, 1, env.ID, protocol.AgentLogsResultPayload{OK: true})
					return &rep, nil
				}
				return nil, nil
			},
			OnError: func(e error) {
				errMu.Lock()
				logged = append(logged, e.Error())
				errMu.Unlock()
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		now := time.Now().UTC().Unix()
		r1, eqErr := cli.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 777}},
		})
		if eqErr == nil {
			t.Fatal("expected disk error on blocked path")
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- cli.Run(ctx) }()

		var serverConn *websocket.Conn
		select {
		case serverConn = <-serverConnCh:
		case <-time.After(3 * time.Second):
			t.Fatal("WS session did not connect")
		}

		// Wait across several retry ticks while disk stays blocked.
		time.Sleep(250 * time.Millisecond)

		// Send a remote diagnostic command; session MUST still be alive on session #1!
		cmdEnv, _ := protocol.NewEnvelope("cmd-logs-1", protocol.TypeAgentLogs, 1, 1, "", protocol.AgentLogsPayload{})
		serverWriteMu.Lock()
		werr := serverConn.WriteJSON(cmdEnv)
		serverWriteMu.Unlock()
		if werr != nil {
			t.Fatalf("failed to write diagnostic command: %v", werr)
		}
		select {
		case replyTo := <-cmdReplyCh:
			if replyTo != "cmd-logs-1" {
				t.Fatalf("unexpected replyTo=%q", replyTo)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CA1-C05 FAILED: agent did not reply to diagnostic command while stats disk was unwritable")
		}

		if gotSess := sessCount.Load(); gotSess != 1 {
			t.Fatalf("CA1-C05 FAILED: disk error caused WS reconnects (sessions=%d, want=1)", gotSess)
		}
		mu.Lock()
		sentWhileBlocked := len(statsRecv)
		mu.Unlock()
		if sentWhileBlocked != 0 {
			t.Fatalf("expected 0 unpersisted stats sent while disk blocked, got %d", sentWhileBlocked)
		}

		// Recover disk -> original report drains and ACKs on the SAME WS session!
		if err := os.Remove(badPath); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cli.PendingStatsCount() == 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		<-done

		if cli.PendingStatsCount() != 0 {
			t.Fatalf("expected stats report delivered after disk recovery, pending=%d", cli.PendingStatsCount())
		}
		if gotSess := sessCount.Load(); gotSess != 1 {
			t.Fatalf("expected single WS session throughout outage+recovery, got %d", gotSess)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(statsRecv) != 1 || statsRecv[0] != r1.ReportID {
			t.Fatalf("expected exact ReportID %q delivered, got %v", r1.ReportID, statsRecv)
		}
		errMu.Lock()
		defer errMu.Unlock()
		foundDiskErr := false
		for _, m := range logged {
			if strings.Contains(m, "checkpoint") {
				foundDiskErr = true
			}
		}
		if !foundDiskErr {
			t.Fatalf("expected checkpoint persistence error logged, got %v", logged)
		}
	})
}
