package main

import (
	"context"
	"net"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type extStatsTestServer struct {
	statscmd.UnimplementedStatsServiceServer
}

func (extStatsTestServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	switch req.Pattern {
	case "user>>>":
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{
				{Name: "user>>>vless-1x::p1-alice>>>traffic>>>uplink", Value: 111},
				{Name: "user>>>vless-1x::p1-alice>>>traffic>>>downlink", Value: 222},
				{Name: "user>>>trojan-2x::p1-alice>>>traffic>>>uplink", Value: 333},
				{Name: "user>>>trojan-2x::p1-alice>>>traffic>>>downlink", Value: 444},
			},
		}, nil
	case "inbound>>>":
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{
				{Name: "inbound>>>vless-1x>>>traffic>>>uplink", Value: 1000},
				{Name: "inbound>>>vless-1x>>>traffic>>>downlink", Value: 2000},
				{Name: "inbound>>>trojan-2x>>>traffic>>>uplink", Value: 3000},
				{Name: "inbound>>>trojan-2x>>>traffic>>>downlink", Value: 4000},
			},
		}, nil
	default:
		return &statscmd.QueryStatsResponse{}, nil
	}
}

func (extStatsTestServer) GetAllOnlineUsers(context.Context, *statscmd.GetAllOnlineUsersRequest) (*statscmd.GetAllOnlineUsersResponse, error) {
	return &statscmd.GetAllOnlineUsersResponse{
		Users: []string{"user>>>vless-1x::p1-alice>>>online"},
	}, nil
}

func (extStatsTestServer) GetStatsOnlineIpList(_ context.Context, req *statscmd.GetStatsRequest) (*statscmd.GetStatsOnlineIpListResponse, error) {
	if req.Name == "user>>>vless-1x::p1-alice>>>online" {
		return &statscmd.GetStatsOnlineIpListResponse{
			Name: req.Name,
			Ips:  map[string]int64{"203.0.113.7": 1700000000},
		}, nil
	}
	return &statscmd.GetStatsOnlineIpListResponse{Name: req.Name}, nil
}

func TestBuildStatsReportExternalModeUserAndInboundStats(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, extStatsTestServer{})
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	cfg := config.DefaultConfig()
	cfg.ServerID = 42
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	rt := newAgentRuntime(cfg)
	defer rt.close()

	report := rt.buildStatsReport()
	if len(report.InboundDeltas) != 2 {
		t.Fatalf("expected 2 inbound deltas, got %+v", report.InboundDeltas)
	}

	byKey := make(map[userInboundKey]protocol.UserTrafficDelta, len(report.UserDeltas))
	for _, d := range report.UserDeltas {
		byKey[userInboundKey{email: d.Email, inboundTag: d.InboundTag}] = d
	}

	vless := byKey[userInboundKey{email: "p1-alice", inboundTag: "vless-1x"}]
	if vless.UpBytes != 111 || vless.DownBytes != 222 || len(vless.OnlineIPs) != 1 || vless.OnlineIPs[0] != "203.0.113.7" {
		t.Fatalf("unexpected vless-1x user delta: %+v", report.UserDeltas)
	}
	trojan := byKey[userInboundKey{email: "p1-alice", inboundTag: "trojan-2x"}]
	if trojan.UpBytes != 333 || trojan.DownBytes != 444 {
		t.Fatalf("unexpected trojan-2x user delta: %+v", report.UserDeltas)
	}
}
