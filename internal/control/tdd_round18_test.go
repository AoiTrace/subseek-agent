package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// T5-08: Marking queued items EverSent=true and Frozen=true on their first
// WS or HTTP send MUST never expand stats_queue.json past MaxPendingStatsBytes.
func TestT508_FirstSendFreezeNeverExceedsCheckpointByteBudget(t *testing.T) {
	nowUnix := time.Now().UTC().Unix()
	for _, budget := range []int{512, 4096} {
		maxSingle := 220
		if budget == 4096 {
			maxSingle = 300
		}
		for _, mode := range []string{"ws", "http"} {
			t.Run(fmt.Sprintf("%s-%d", mode, budget), func(t *testing.T) {
				qPath := filepath.Join(t.TempDir(), "stats_queue.json")
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Return 500 so HTTP leaves the frozen item persisted on disk.
					http.Error(w, "upstream down", http.StatusInternalServerError)
				}))
				defer srv.Close()

				cli, err := NewClient(ClientConfig{
					ServerID:             1,
					Token:                "tok",
					Secret:               "sec",
					Mode:                 mode,
					MasterURL:            srv.URL,
					StatsQueuePath:       qPath,
					MaxPendingStats:      64,
					MaxPendingStatsBytes: budget,
					MaxSingleReportBytes: maxSingle,
				})
				if err != nil {
					t.Fatal(err)
				}

				// Fill queue near budget with multiple unfrozen, never-sent items.
				for i := 0; i < 64; i++ {
					rep := &protocol.StatsReportPayload{
						WindowStart: nowUnix - 15,
						WindowEnd:   nowUnix,
						UserDeltas: []protocol.UserTrafficDelta{{
							Email:      fmt.Sprintf("u%02d-%s@s", i, strings.Repeat("a", 8)),
							InboundTag: "vless-in",
							UpBytes:    100 + int64(i),
						}},
					}
					if _, eerr := cli.EnqueueStats(rep); eerr != nil {
						break
					}
				}
				// Squeeze a final smaller item if space allows so the file lands within ~10-25B of budget.
				for padLen := 140; padLen >= 0; padLen -= 2 {
					rep := &protocol.StatsReportPayload{
						WindowStart: nowUnix - 15,
						WindowEnd:   nowUnix,
						UserDeltas: []protocol.UserTrafficDelta{{
							Email:      fmt.Sprintf("p%s@s", strings.Repeat("z", padLen)),
							InboundTag: "in",
							UpBytes:    1,
						}},
					}
					if _, eerr := cli.EnqueueStats(rep); eerr == nil {
						break
					}
				}

				rawBefore, err := os.ReadFile(qPath)
				if err != nil {
					t.Fatalf("read before send: %v", err)
				}
				if len(rawBefore) > budget {
					t.Fatalf("setup exceeded budget %d: %d", budget, len(rawBefore))
				}

				// Trigger first send (sets EverSent=true, Frozen=true and persists).
				if mode == "ws" {
					if err := cli.flushWSStats(func(protocol.Envelope) error { return nil }); err != nil {
						t.Fatalf("flushWSStats: %v", err)
					}
				} else {
					cli.pushStats(context.Background(), "/api/agent/report")
				}

				rawAfter, err := os.ReadFile(qPath)
				if err != nil {
					t.Fatalf("read after send: %v", err)
				}
				if len(rawAfter) > budget {
					t.Fatalf("T5-08 FAILED (%s, budget=%d): first send expanded checkpoint from %d B to %d B (> %d B)",
						mode, budget, len(rawBefore), len(rawAfter), budget)
				}
				if len(rawAfter) > len(rawBefore) {
					t.Fatalf("T5-08 FAILED (%s, budget=%d): checkpoint grew on freeze: before=%d after=%d",
						mode, budget, len(rawBefore), len(rawAfter))
				}

				var ck TelemetryCheckpoint
				if err := json.Unmarshal(rawAfter, &ck); err != nil {
					t.Fatal(err)
				}
				if len(ck.Items) == 0 || !ck.Items[0].EverSent || !ck.Items[0].Frozen {
					t.Fatalf("expected persisted EverSent=true, Frozen=true on first item, got %+v", ck.Items)
				}
			})
		}
	}
}
