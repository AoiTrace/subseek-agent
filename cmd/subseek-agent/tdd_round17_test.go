package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func prefillCheckpointFull(t *testing.T, qPath string, newCli func() *control.Client) *control.Client {
	t.Helper()
	// Fill until encoded size >= MaxPendingStatsBytes (4096) so CheckpointFull()==true.
	ck := control.TelemetryCheckpoint{
		Version: 1,
		Items: []control.QueuedStatsItem{{
			Report: &protocol.StatsReportPayload{
				ReportID: "full-blocker",
				UserDeltas: []protocol.UserTrafficDelta{{
					Email: "blocker-" + strings.Repeat("x", 4000) + "@subseek",
				}},
			},
			EverSent: true,
			Frozen:   true,
		}},
	}
	raw, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 4096 {
		t.Fatalf("expected prefill >= 4096 bytes, got %d", len(raw))
	}
	if err := os.WriteFile(qPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cli := newCli()
	if !cli.CheckpointFull() {
		t.Fatalf("expected CheckpointFull()==true after writing %d bytes", len(raw))
	}
	return cli
}

func sumEmailUp(t *testing.T, qPath, email string) int64 {
	t.Helper()
	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, it := range ck.Items {
		if it.Report == nil {
			continue
		}
		for _, u := range it.Report.UserDeltas {
			if u.Email == email {
				total += u.UpBytes
			}
		}
	}
	if ck.StagedReport != nil {
		for _, u := range ck.StagedReport.UserDeltas {
			if u.Email == email {
				total += u.UpBytes
			}
		}
	}
	return total
}

func sendSOCKS5TCPBytes(t *testing.T, socksAddr string, targetPort int, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", socksAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks5 greet write: %v", err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greet read: err=%v resp=%x", err, greet)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks5 connect write: %v", err)
	}
	var resp [10]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		t.Fatalf("socks5 connect read: err=%v resp=%x", err, resp)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("socks5 payload write: %v", err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		t.Fatalf("socks5 ack read: %v", err)
	}
}

// R16-C01: While CheckpointFull()==true in ModeEmbedded, sampling must NOT split
// a.registry.SnapshotAndReset from emb.ReadAllStats(false), otherwise mirrored
// traffic is billed twice (2000 B instead of 1000 B).
func TestRound17_EmbeddedCheckpointFullDoesNotDoubleBillUserTraffic(t *testing.T) {
	// Loopback sink reads exact 1000 bytes and sends 1-byte ack.
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sinkLn.Close()
	sinkPort := sinkLn.Addr().(*net.TCPAddr).Port

	const payloadSize = 1000
	sinkDone := make(chan error, 1)
	go func() {
		c, aerr := sinkLn.Accept()
		if aerr != nil {
			sinkDone <- aerr
			return
		}
		defer c.Close()
		buf := make([]byte, payloadSize)
		if _, rerr := io.ReadFull(c, buf); rerr != nil {
			sinkDone <- rerr
			return
		}
		_, werr := c.Write([]byte{0x42})
		sinkDone <- werr
	}()

	const aliceUUID = "11111111-1111-1111-1111-111111111111"
	vlessPort := pickFreePort(t)
	serverCfg := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"stats": {},
		"policy": {
			"levels": {
				"0": {
					"statsUserUplink": true,
					"statsUserDownlink": true,
					"statsUserOnline": true
				}
			},
			"system": {
				"statsInboundUplink": true,
				"statsInboundDownlink": true
			}
		},
		"inbounds": [{
			"tag": "vless-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "vless",
			"settings": {
				"decryption": "none",
				"clients": [{"id": "%s", "email": "alice@subseek", "level": 0}]
			}
		}],
		"outbounds": [{
			"tag": "direct",
			"protocol": "freedom",
			"settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}
		}]
	}`, vlessPort, aliceUUID)

	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeEmbedded
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()

	newCli := func() *control.Client {
		c, cerr := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      128,
			MaxPendingStatsBytes: 4096,
			MaxSingleReportBytes: 512,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		return c
	}

	if res := rt.xrayCtrl.SyncConfig(context.Background(), protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		ConfigHash: "h1",
		FullConfig: json.RawMessage(serverCfg),
	}); !res.OK || !rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("start embedded xray server failed: %+v", res)
	}

	// Local SOCKS5 -> VLESS client using an isolated EmbeddedManager.
	socksPort := pickFreePort(t)
	clientCfg := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{
			"tag": "local-socks",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "socks",
			"settings": {"auth": "noauth", "udp": false}
		}],
		"outbounds": [{
			"tag": "to-server",
			"protocol": "vless",
			"settings": {
				"vnext": [{
					"address": "127.0.0.1",
					"port": %d,
					"users": [{"id": "%s", "encryption": "none"}]
				}]
			}
		}]
	}`, socksPort, vlessPort, aliceUUID)
	proxyClient := xray.NewEmbeddedManager(limiter.NewRegistry(), "")
	if err := proxyClient.StartJSON([]byte(clientCfg)); err != nil {
		t.Fatalf("start local vless client failed: %v", err)
	}
	defer proxyClient.Close()

	// Make CheckpointFull()==true before sending real 1000 B through embedded Xray.
	cli := prefillCheckpointFull(t, qPath, newCli)
	rt.client = cli

	payload := []byte(strings.Repeat("A", payloadSize))
	sendSOCKS5TCPBytes(t, fmt.Sprintf("127.0.0.1:%d", socksPort), sinkPort, payload)
	if serr := <-sinkDone; serr != nil {
		t.Fatalf("sink failed: %v", serr)
	}

	// Wait until embedded stats.Manager has observed the exact 1000 B uplink.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		uStats, _, _ := rt.xrayCtrl.Embedded().ReadAllStats(false)
		if uStats["alice@subseek"][0] >= payloadSize {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	uStats, _, _ := rt.xrayCtrl.Embedded().ReadAllStats(false)
	wantUp := uStats["alice@subseek"][0]
	if wantUp != payloadSize {
		t.Fatalf("expected embedded stats uplink == %d, got %d (map=%v)", payloadSize, wantUp, uStats)
	}

	// Sample while CheckpointFull()==true (must NOT drain registry separately from emb).
	if !cli.CheckpointFull() {
		t.Fatal("expected CheckpointFull()==true before full-checkpoint sample")
	}
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	// Drain checkpoint (ACK simulation) and sample again with zero new traffic.
	u1, _, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-drain sample failed: %v", err)
	}
	u2, _, _ := drainFillerAndSumAlice(t, qPath, newCli)

	if got := u1 + u2; got != wantUp {
		t.Fatalf("R16-C01 FAILED: expected Alice uplink == %d (single window), got %d (pre=%d post=%d)", wantUp, got, u1, u2)
	}
}

// R16-C02 (2A): After 3 empty-epoch ticks degrade and commit full cumulative 1500 B
// (extVerifiedEpoch == "" && extPersistedChanged == true), stale pendingUncommittedExt
// (1000 B from "111:10") MUST be cleared so a later restart to "222:99" (100 B) reports
// 1600 B total, never 2600 B.
func TestRound17_ExternalDegradationAfterBackpressureDoesNotReAddStaleCache(t *testing.T) {
	rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

	setEpoch("111:10")
	mock.set(0, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("baseline sample failed: %v", err)
	}

	// Prefill near full and produce 1000 B at "111:10" under !CanCommitAll backpressure.
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
	rt.client = cli
	mock.set(1000, 1000)
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	// Drain filler items so subsequent ticks commit cleanly.
	u0, i0, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli

	// 3 consecutive empty-epoch ticks while counter rises to 1500 B.
	// Verified 1000 B from "111:10" (kept in carryOverReport during backpressure) flushes
	// as soon as queue space opens; tick 2 holds (0/0); tick 3 degrades and emits the
	// remaining 500 B, totaling exactly 1500/1500 (never double-counting stale bytes).
	setEpoch("")
	mock.set(1500, 1500)
	var totalUser, totalInb int64 = u0, i0
	for tick := 1; tick <= 3; tick++ {
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("empty-epoch tick %d failed: %v", tick, err)
		}
		u, inb, nextCli := drainFillerAndSumAlice(t, qPath, newCli)
		cli = nextCli
		rt.client = cli
		totalUser += u
		totalInb += inb
		if tick == 2 && (u != 0 || inb != 0) {
			t.Fatalf("tick %d: expected hold (0/0), got %d/%d", tick, u, inb)
		}
	}
	if totalUser != 1500 || totalInb != 1500 {
		t.Fatalf("expected 1500/1500 after 3rd empty-epoch degradation, got %d/%d", totalUser, totalInb)
	}

	// External restarts with new epoch "222:99" and 100 B -> must emit ONLY 100 B (total 1600 B).
	setEpoch("222:99")
	mock.set(100, 100)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("restart sample failed: %v", err)
	}
	uFinal, iFinal, _ := drainFillerAndSumAlice(t, qPath, newCli)
	totalUser += uFinal
	totalInb += iFinal

	if totalUser != 1600 {
		t.Fatalf("R16-C02(2A) FAILED: expected total UserDeltas == 1600, got %d (restart tick=%d)", totalUser, uFinal)
	}
	if totalInb != 1600 {
		t.Fatalf("R16-C02(2A) FAILED: expected total InboundDeltas == 1600, got %d (restart tick=%d)", totalInb, iFinal)
	}
}

// R16-C02 (2B): When external Xray stops and mode switches away from ModeExternal
// (to ModeDisabled or ModeEmbedded), pendingUncommittedExt MUST be promoted and flushed
// instead of being stranded forever.
func TestRound17_ExternalSwitchToDisabledFlushesPendingUncommittedCache(t *testing.T) {
	rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

	var (
		mu         sync.Mutex
		extRunning = true
	)
	rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == "systemctl" && len(args) >= 1 && args[0] == "is-active" {
			if extRunning {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), fmt.Errorf("inactive")
		}
		return []byte("ok"), nil
	}

	setEpoch("111:10")
	mock.set(0, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("baseline sample failed: %v", err)
	}

	// Cache 1000 B in pendingUncommittedExt during backpressure.
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
	rt.client = cli
	mock.set(1000, 1000)
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	// External stops out-of-band, then agent switches to ModeDisabled via dynamic Ack.
	mu.Lock()
	extRunning = false
	mu.Unlock()
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleFull,
		XrayMode: xray.ModeDisabled,
	})
	if rt.xrayCtrl.Mode() != xray.ModeDisabled {
		t.Fatalf("expected ModeDisabled, got %s", rt.xrayCtrl.Mode())
	}

	// Drain queue and sample again in ModeDisabled -> 1000 B must flush cleanly.
	u1, i1, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-disable sample failed: %v", err)
	}
	u2, i2, _ := drainFillerAndSumAlice(t, qPath, newCli)

	if got := u1 + u2; got != 1000 {
		t.Fatalf("R16-C02(2B) FAILED: expected Alice UserDeltas == 1000 after switch to disabled, got %d (pre=%d post=%d)", got, u1, u2)
	}
	if got := i1 + i2; got != 1000 {
		t.Fatalf("R16-C02(2B) FAILED: expected InboundDeltas == 1000 after switch to disabled, got %d (pre=%d post=%d)", got, i1, i2)
	}
}

// R16-C02 (2C): Residual traffic in a.registry (e.g. 50 B from hot switch) must NOT
// prevent caching external uncommitted deltas during !CanCommitAll backpressure.
func TestRound17_ExternalBackpressureWithResidualRegistryConservesAcrossRestart(t *testing.T) {
	rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

	setEpoch("111:10")
	mock.set(0, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("baseline sample failed: %v", err)
	}

	// Prefill near full and inject residual 50 B into a.registry alongside external 1000 B.
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
	rt.client = cli
	rt.registry.AddUpForInbound("residual@subseek", "vless-in", 50)
	mock.set(1000, 1000)
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	// External restarts to "222:99" with 600 B.
	setEpoch("222:99")
	mock.set(600, 600)

	// Drain queue and sample again.
	resPre := sumEmailUp(t, qPath, "residual@subseek")
	u1, i1, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-drain sample failed: %v", err)
	}
	resPost := sumEmailUp(t, qPath, "residual@subseek")
	u2, i2, _ := drainFillerAndSumAlice(t, qPath, newCli)

	if got := u1 + u2; got != 1600 {
		t.Fatalf("R16-C02(2C) FAILED: expected Alice UserDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, u1, u2)
	}
	if got := i1 + i2; got != 1600 {
		t.Fatalf("R16-C02(2C) FAILED: expected InboundDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, i1, i2)
	}
	if got := resPre + resPost; got != 50 {
		t.Fatalf("R16-C02(2C) FAILED: expected residual@subseek == 50, got %d (pre=%d post=%d)", got, resPre, resPost)
	}
}

// R16-R01: Pure external backpressure ticks (no registry traffic, NICDelta == 0)
// must NOT bypass the backpressure check and consume unknownEpochStreak.
func TestRound17_PureExternalBackpressureDoesNotConsumeUnknownEpochStreak(t *testing.T) {
	rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

	// Step 1: Establish trusted epoch "111:10" with counter 1000 B.
	setEpoch("111:10")
	mock.set(1000, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("initial baseline sample failed: %v", err)
	}
	_, _, cli = drainFillerAndSumAlice(t, qPath, newCli)

	// Prime collector and prefill near full (~3960/4096 B). NO registry traffic injected.
	rt.collector.Collect()
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
	rt.client = cli

	// Step 2: 2 empty-epoch ticks at 1500 B under backpressure (pure external, NICDelta == 0).
	setEpoch("")
	mock.set(1500, 0)
	for i := 1; i <= 2; i++ {
		if cli.CheckpointFull() {
			t.Fatalf("tick %d: expected CheckpointFull()==false", i)
		}
		_ = rt.collectAndEnqueueStatsWithClient(cli)
		if rt.carryOverReport != nil && (rt.carryOverReport.NICDelta.Rx != 0 || rt.carryOverReport.NICDelta.Tx != 0) {
			t.Fatalf("tick %d: expected NICDelta==0 for pure external test, got %+v", i, rt.carryOverReport.NICDelta)
		}
	}

	// Step 3: Drain queue and run 1 empty-epoch tick at 1500 B.
	// With CanCommitAll dummy probe removed (C5-01), ticks 1-2 advance unknownEpochStreak
	// and tick 3 degrades provisionally (500 B) while preserving LastVerifiedEpoch="111:10"
	// and DegradedEmittedUsers["alice@subseek"]=500 B (C5-02).
	uPre, _, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-drain empty-epoch tick failed: %v", err)
	}
	uDeg, _, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if base := rt.extBaseline.Snapshot(); base.LastVerifiedEpoch != "111:10" || base.DegradedEmittedUsers["alice@subseek"][0] != 500 {
		t.Fatalf("expected degraded reconciliation anchor 111:10/500, got %+v", base)
	}

	// Step 4: Recover with new epoch "222:99" at 1600 B -> reconciles 1600 - 500 = 1100 B,
	// conserving exact total 1000 + 500 + 1100 = 2600 B.
	setEpoch("222:99")
	mock.set(1600, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("recovery sample failed: %v", err)
	}
	uRec, _, _ := drainFillerAndSumAlice(t, qPath, newCli)
	if got := 1000 + uPre + uDeg + uRec; got != 2600 {
		t.Fatalf("expected exact conserved total 2600 B (1000 + %d + %d + %d), got %d", uPre, uDeg, uRec, got)
	}
}

// R16-R02: Dedicated TypeXrayModeSwitch must return NeedFullSync=true, reset
// client.ConfigVersion() to 0, and allow an immediately following authoritative
// full sync with the exact same Version=5 and ConfigHash to replace unmanaged
// inbounds and subseek-api-in.
func TestRound17_DedicatedSwitchModeResetsConfigVersionAndAppliesSameHashAuthoritativeFullSync(t *testing.T) {
	confDir := t.TempDir()
	extPort := pickFreePort(t)
	unmanagedPort := pickFreePort(t)
	apiPort := pickFreePort(t)

	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayConfDir = confDir
	cfg.XrayAPIAddr = fmt.Sprintf("127.0.0.1:%d", apiPort)
	cfg.StatsQueuePath = filepath.Join(t.TempDir(), "stats_queue.json")
	rt := newAgentRuntime(cfg)
	defer rt.close()

	var (
		extMu     sync.Mutex
		extActive = true
	)
	rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		extMu.Lock()
		defer extMu.Unlock()
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "is-active":
				if extActive {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), fmt.Errorf("exit status 3")
			case "stop":
				extActive = false
			case "start":
				extActive = true
			}
		}
		return []byte("ok"), nil
	}

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:        1,
		Token:           "t",
		Secret:          "s",
		Mode:            "ws",
		MasterURL:       "http://127.0.0.1:1",
		StatsQueuePath:  cfg.StatsQueuePath,
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Step 1: Sync authoritative v5 config in ModeExternal.
	authCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-auth","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, extPort)
	sum := sha256.Sum256([]byte(authCfg))
	authHash := hex.EncodeToString(sum[:])

	syncEnv, _ := protocol.NewEnvelope("sync-1", protocol.TypeXrayConfigSync, 1, 1, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: authHash,
		FullConfig: json.RawMessage(authCfg),
	})
	syncRep, err := rt.handleCommand(context.Background(), syncEnv)
	if err != nil || syncRep == nil {
		t.Fatalf("initial external sync failed: err=%v rep=%+v", err, syncRep)
	}
	syncRes, _ := protocol.DecodePayload[protocol.XrayConfigSyncResultPayload](*syncRep)
	if !syncRes.OK || cli.ConfigVersion() != 5 || rt.xrayCtrl.ConfigVersion() != 5 {
		t.Fatalf("unexpected initial sync result: %+v cliVer=%d ctrlVer=%d", syncRes, cli.ConfigVersion(), rt.xrayCtrl.ConfigVersion())
	}

	// Inject an unmanaged inbound JSON file into confDir so merge_confdir pulls it (and subseek-api-in) into embedded.
	unmanagedJSON := fmt.Sprintf(`{"inbounds":[{"tag":"unmanaged-in","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}]}`, unmanagedPort)
	if err := os.WriteFile(filepath.Join(confDir, "10-unmanaged.json"), []byte(unmanagedJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Step 2: Dedicated SwitchMode(embedded, merge_confdir: true).
	swEnv, _ := protocol.NewEnvelope("sw-1", protocol.TypeXrayModeSwitch, 1, 2, "", protocol.XrayModeSwitchPayload{
		TargetMode:   xray.ModeEmbedded,
		MergeConfDir: true,
		ConfDir:      confDir,
	})
	swRep, err := rt.handleCommand(context.Background(), swEnv)
	if err != nil || swRep == nil {
		t.Fatalf("SwitchMode command failed: err=%v rep=%+v", err, swRep)
	}
	swRes, _ := protocol.DecodePayload[protocol.XrayModeSwitchResultPayload](*swRep)
	if !swRes.OK || swRes.ActiveMode != xray.ModeEmbedded || !swRes.NeedFullSync {
		t.Fatalf("R16-R02 FAILED: expected OK=true ActiveMode=embedded NeedFullSync=true, got %+v", swRes)
	}
	if cli.ConfigVersion() != 0 || rt.xrayCtrl.ConfigVersion() != 0 || rt.xrayCtrl.ConfigHash() != "" {
		t.Fatalf("R16-R02 FAILED: expected configVersion/hash reset after SwitchMode, got cli=%d ctrl=%d hash=%q",
			cli.ConfigVersion(), rt.xrayCtrl.ConfigVersion(), rt.xrayCtrl.ConfigHash())
	}

	// Step 3: Immediately push same Version=5, same ConfigHash authoritative full sync.
	syncEnv2, _ := protocol.NewEnvelope("sync-2", protocol.TypeXrayConfigSync, 1, 3, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: authHash,
		FullConfig: json.RawMessage(authCfg),
	})
	syncRep2, err := rt.handleCommand(context.Background(), syncEnv2)
	if err != nil || syncRep2 == nil {
		t.Fatalf("authoritative full sync failed: err=%v rep=%+v", err, syncRep2)
	}
	syncRes2, _ := protocol.DecodePayload[protocol.XrayConfigSyncResultPayload](*syncRep2)
	if !syncRes2.OK || syncRes2.Applied == 0 {
		t.Fatalf("R16-R02 FAILED: expected same-hash authoritative full sync Applied>0, got %+v", syncRes2)
	}

	scan := rt.xrayCtrl.ScanInbounds(context.Background(), protocol.XrayInboundsScanPayload{})
	if !scan.OK {
		t.Fatalf("ScanInbounds failed: %+v", scan)
	}
	var tags []string
	for _, inb := range scan.Inbounds {
		if inb.Tag == "unmanaged-in" || inb.Tag == "subseek-api-in" {
			t.Fatalf("R16-R02 FAILED: stale merged inbound %q survived authoritative full sync (inbounds=%+v)", inb.Tag, scan.Inbounds)
		}
		tags = append(tags, inb.Tag)
	}
	if len(tags) != 1 || tags[0] != "vless-auth" {
		t.Fatalf("expected sole inbound vless-auth after authoritative sync, got %v", tags)
	}
}
