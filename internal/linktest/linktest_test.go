package linktest

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestComputeRTTStats(t *testing.T) {
	minMs, avgMs, p50Ms, p95Ms, jitterMs, lossPct := ComputeRTTStats([]float64{10, 20, 30, 40}, 5)
	if minMs != 10 || avgMs != 25 || p50Ms != 25 || p95Ms != 38.5 || jitterMs != 10 || lossPct != 20 {
		t.Fatalf("unexpected stats: min=%v avg=%v p50=%v p95=%v jitter=%v loss=%v", minMs, avgMs, p50Ms, p95Ms, jitterMs, lossPct)
	}
	_, _, _, _, _, lossAll := ComputeRTTStats(nil, 4)
	if lossAll != 100 {
		t.Fatalf("expected 100%% loss, got %v", lossAll)
	}
}

func TestProbeHops(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	deadPort, err := pickFreeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	res := ProbeHops(context.Background(), protocol.ForwardHopProbePayload{
		TaskID: "hp-1",
		Targets: []protocol.HopProbeTarget{
			{HopID: "ok-hop", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "tcp"},
			{HopID: "dead-hop", Host: "127.0.0.1", Port: deadPort, Protocol: "tcp"},
		},
		Samples:   3,
		TimeoutMs: 500,
	})
	if res.TaskID != "hp-1" || len(res.Results) != 2 {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	if !res.Results[0].OK || res.Results[0].LossPct != 0 {
		t.Fatalf("expected ok-hop to succeed: %+v", res.Results[0])
	}
	if res.Results[1].OK || res.Results[1].LossPct != 100 {
		t.Fatalf("expected dead-hop to fail: %+v", res.Results[1])
	}
}

func TestBuiltinTCPSpeedtestAuthOneTimeAndStreams(t *testing.T) {
	svc := NewService()
	svc.ForceBuiltin = true
	defer svc.Close()

	srvRes := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "srv-1", Action: "start_server", ListenPort: 0, TTLSec: 15, Token: "ephemeral-secret",
	})
	if !srvRes.OK || srvRes.Engine != EngineBuiltinTCP || srvRes.ListenPort == 0 {
		t.Fatalf("start_server failed: %+v", srvRes)
	}

	// Wrong token rejected.
	badRes := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "c-bad", Action: "run_client", TargetHost: "127.0.0.1", TargetPort: srvRes.ListenPort,
		DurationSec: 1, Streams: 1, Token: "wrong",
	})
	if badRes.OK {
		t.Fatalf("expected wrong token rejected, got %+v", badRes)
	}

	// Upload test with 4 streams succeeds.
	upRes := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "c-up", Action: "run_client", TargetHost: "127.0.0.1", TargetPort: srvRes.ListenPort,
		DurationSec: 1, Streams: 4, Reverse: false, Token: "ephemeral-secret",
	})
	if !upRes.OK || upRes.Engine != EngineBuiltinTCP || upRes.Bytes == 0 || upRes.MbpsUp <= 0 {
		t.Fatalf("upload speedtest failed: %+v", upRes)
	}

	// Replay with same one-time token fails (server closes after test).
	replayRes := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "c-replay", Action: "run_client", TargetHost: "127.0.0.1", TargetPort: srvRes.ListenPort,
		DurationSec: 1, Streams: 1, Token: "ephemeral-secret",
	})
	if replayRes.OK {
		t.Fatalf("expected one-time token replay rejected, got %+v", replayRes)
	}

	// Reverse (download) test.
	srvRes2 := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "srv-2", Action: "start_server", ListenPort: 0, TTLSec: 15, Token: "dl-secret",
	})
	if !srvRes2.OK {
		t.Fatalf("start_server 2 failed: %+v", srvRes2)
	}
	downRes := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "c-down", Action: "run_client", TargetHost: "127.0.0.1", TargetPort: srvRes2.ListenPort,
		DurationSec: 1, Streams: 2, Reverse: true, Token: "dl-secret",
	})
	if !downRes.OK || downRes.Bytes == 0 || downRes.MbpsDown <= 0 {
		t.Fatalf("download speedtest failed: %+v", downRes)
	}

	// Wait briefly for ephemeral server self-cleanup.
	time.Sleep(100 * time.Millisecond)
	if svc.ActiveServers() != 0 {
		t.Fatalf("expected 0 active servers after completion, got %d", svc.ActiveServers())
	}
}

func TestExternalIperf3ArgsAndJSONParsing(t *testing.T) {
	svc := NewService()
	svc.LookPath = func(bin string) (string, error) { return "/usr/bin/iperf3", nil }
	var capturedArgs []string
	svc.RunIperf = func(ctx context.Context, bin string, args []string) ([]byte, error) {
		capturedArgs = args
		return []byte(`{
			"end": {
				"sum_sent": {"bytes": 100000000, "bits_per_second": 800000000, "retransmits": 3},
				"sum_received": {"bytes": 99000000, "bits_per_second": 792000000},
				"streams": [{"sender": {"mean_rtt": 12300}}]
			}
		}`), nil
	}

	// Flag injection target hosts rejected.
	for _, evil := range []string{"-c;id", "--help", "[not-ip]", "[::1", "bad host"} {
		bad := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
			TaskID: "inj", Action: "run_client", TargetHost: evil, TargetPort: 5201,
		})
		if bad.OK {
			t.Fatalf("expected host %q rejected", evil)
		}
	}

	// IPv6 targets (bare and bracketed) accepted and normalized cleanly.
	for _, v6 := range []string{"::1", "[::1]", "2001:db8::42"} {
		v6Res := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
			TaskID: "v6", Action: "run_client", TargetHost: v6, TargetPort: 5201,
			DurationSec: 5, Streams: 2,
		})
		if !v6Res.OK {
			t.Fatalf("expected IPv6 host %q accepted, got %+v", v6, v6Res)
		}
		want := strings.Trim(v6, "[]")
		if len(capturedArgs) < 3 || capturedArgs[2] != want {
			t.Fatalf("expected normalized -c %q, got args=%v", want, capturedArgs)
		}
	}

	res := svc.Handle(context.Background(), protocol.ForwardIperf3Payload{
		TaskID: "ext-1", Action: "run_client", TargetHost: "198.51.100.2", TargetPort: 5201,
		DurationSec: 5, Streams: 4, Reverse: false,
	})
	if !res.OK || res.Engine != EngineIperf3 || res.MbpsUp != 800 || res.Retransmits != 3 || res.RTTMs != 12.3 {
		t.Fatalf("unexpected external iperf3 result: %+v", res)
	}
	joined := strings.Join(capturedArgs, " ")
	if joined != "-J -c 198.51.100.2 -p 5201 -t 5 -P 4" {
		t.Fatalf("unexpected iperf3 args: %q", joined)
	}
}
