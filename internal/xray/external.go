package xray

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	xprot "github.com/xtls/xray-core/common/protocol"
	xserial "github.com/xtls/xray-core/common/serial"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// CmdRunner abstracts external service control commands for testing.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ExternalManager manages an external Xray process/systemd service, confdir JSON files,
// and gRPC HandlerService/StatsService calls.
type ExternalManager struct {
	ServiceName string
	BinaryPath  string
	ConfDir     string
	APIAddr     string
	RunCmd      CmdRunner
}

// NewExternalManager builds an ExternalManager with safe defaults.
func NewExternalManager(serviceName, binaryPath, confDir, apiAddr string) *ExternalManager {
	if serviceName == "" {
		serviceName = "xray"
	}
	if apiAddr == "" {
		apiAddr = "127.0.0.1:10085"
	}
	return &ExternalManager{
		ServiceName: serviceName,
		BinaryPath:  binaryPath,
		ConfDir:     confDir,
		APIAddr:     apiAddr,
		RunCmd:      defaultCmdRunner,
	}
}

func (e *ExternalManager) runner() CmdRunner {
	if e.RunCmd != nil {
		return e.RunCmd
	}
	return defaultCmdRunner
}

// Stop stops the external Xray systemd service (or falls back to pkill binary name safely).
func (e *ExternalManager) Stop(ctx context.Context) error {
	if _, err := e.runner()(ctx, "systemctl", "stop", e.ServiceName); err == nil {
		return nil
	}
	if e.BinaryPath != "" {
		_, _ = e.runner()(ctx, "pkill", "-x", filepath.Base(e.BinaryPath))
	}
	return nil
}

// Start starts the external Xray systemd service.
func (e *ExternalManager) Start(ctx context.Context) error {
	out, err := e.runner()(ctx, "systemctl", "start", e.ServiceName)
	if err != nil {
		return fmt.Errorf("systemctl start %s: %w (%s)", e.ServiceName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsRunning checks whether the external Xray service reports active.
func (e *ExternalManager) IsRunning(ctx context.Context) bool {
	out, err := e.runner()(ctx, "systemctl", "is-active", e.ServiceName)
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

// WriteConfigAtomic writes rawJSON into confdir/00-subseek.json atomically.
func (e *ExternalManager) WriteConfigAtomic(rawJSON []byte) (string, error) {
	if e.ConfDir == "" {
		return "", fmt.Errorf("external xray confdir is empty")
	}
	if err := os.MkdirAll(e.ConfDir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(e.ConfDir, "00-subseek.json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, rawJSON, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return dst, nil
}

func (e *ExternalManager) dialGRPC() (*grpc.ClientConn, error) {
	return grpc.NewClient(e.APIAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// ListInbounds queries HandlerService.ListInbounds and fetches users per inbound.
func (e *ExternalManager) ListInbounds(ctx context.Context, includeUsers bool) ([]wproto.ScannedInbound, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	hc := proxymancmd.NewHandlerServiceClient(conn)
	resp, err := hc.ListInbounds(ctx, &proxymancmd.ListInboundsRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]wproto.ScannedInbound, 0, len(resp.Inbounds))
	for _, inb := range resp.Inbounds {
		item := wproto.ScannedInbound{Tag: inb.Tag}
		if inb.ProxySettings != nil {
			item.Protocol = inb.ProxySettings.Type
		}
		if includeUsers {
			if ur, err := hc.GetInboundUsers(ctx, &proxymancmd.GetInboundUserRequest{Tag: inb.Tag}); err == nil {
			for _, u := range ur.Users {
				item.Users = append(item.Users, wproto.ScannedUser{Email: u.Email, Level: u.Level})
			}
		}
		}
		out = append(out, item)
	}
	return out, nil
}

// AddUser calls HandlerService.AlterInbound with AddUserOperation.
func (e *ExternalManager) AddUser(ctx context.Context, cred wproto.UserCredential) error {
	acct, err := buildUserAccount(cred)
	if err != nil {
		return err
	}
	conn, err := e.dialGRPC()
	if err != nil {
		return err
	}
	defer conn.Close()

	hc := proxymancmd.NewHandlerServiceClient(conn)
	op := &proxymancmd.AddUserOperation{
		User: &xprot.User{
			Level:   cred.Level,
			Email:   cred.Email,
			Account: acct,
		},
	}
	_, err = hc.AlterInbound(ctx, &proxymancmd.AlterInboundRequest{
		Tag:       cred.EffectiveTag(),
		Operation: xserial.ToTypedMessage(op),
	})
	return err
}

// RemoveUser calls HandlerService.AlterInbound with RemoveUserOperation.
func (e *ExternalManager) RemoveUser(ctx context.Context, tag, email string) error {
	conn, err := e.dialGRPC()
	if err != nil {
		return err
	}
	defer conn.Close()

	hc := proxymancmd.NewHandlerServiceClient(conn)
	_, err = hc.AlterInbound(ctx, &proxymancmd.AlterInboundRequest{
		Tag:       tag,
		Operation: xserial.ToTypedMessage(&proxymancmd.RemoveUserOperation{Email: email}),
	})
	return err
}

// QueryUserStats calls StatsService.QueryStats and returns uplink/downlink totals by email.
func (e *ExternalManager) QueryUserStats(ctx context.Context, reset bool) (map[string][2]int64, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sc := statscmd.NewStatsServiceClient(conn)
	resp, err := sc.QueryStats(ctx, &statscmd.QueryStatsRequest{
		Pattern: "user>>>",
		Reset_:  reset,
	})
	if err != nil {
		return nil, err
	}
	result := make(map[string][2]int64)
	for _, s := range resp.Stat {
		parts := strings.Split(s.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		cur := result[parts[1]]
		if parts[3] == "uplink" {
			cur[0] = s.Value
		} else if parts[3] == "downlink" {
			cur[1] = s.Value
		}
		result[parts[1]] = cur
	}
	return result, nil
}

// QueryInboundStats calls StatsService.QueryStats for inbound>>> counters.
func (e *ExternalManager) QueryInboundStats(ctx context.Context, reset bool) (map[string][2]int64, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sc := statscmd.NewStatsServiceClient(conn)
	resp, err := sc.QueryStats(ctx, &statscmd.QueryStatsRequest{
		Pattern: "inbound>>>",
		Reset_:  reset,
	})
	if err != nil {
		return nil, err
	}
	result := make(map[string][2]int64)
	for _, s := range resp.Stat {
		parts := strings.Split(s.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		cur := result[parts[1]]
		if parts[3] == "uplink" {
			cur[0] = s.Value
		} else if parts[3] == "downlink" {
			cur[1] = s.Value
		}
		result[parts[1]] = cur
	}
	return result, nil
}

// QueryOnlineIPs calls StatsService.GetAllOnlineUsers and GetStatsOnlineIpList,
// returning online client IPs keyed by user email (including composite keys).
// Gracefully returns nil when the external core does not support online IP RPCs.
func (e *ExternalManager) QueryOnlineIPs(ctx context.Context) (map[string][]string, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sc := statscmd.NewStatsServiceClient(conn)
	usersResp, err := sc.GetAllOnlineUsers(ctx, &statscmd.GetAllOnlineUsersRequest{})
	if err != nil {
		if code := status.Code(err); code == codes.Unimplemented || code == codes.NotFound {
			return nil, nil
		}
		return nil, err
	}
	if len(usersResp.Users) == 0 {
		return nil, nil
	}

	online := make(map[string][]string, len(usersResp.Users))
	for _, rawName := range usersResp.Users {
		statName := rawName
		email := rawName
		if strings.HasPrefix(rawName, "user>>>") {
			email = strings.TrimSuffix(strings.TrimPrefix(rawName, "user>>>"), ">>>online")
		} else {
			statName = "user>>>" + rawName + ">>>online"
		}
		ipResp, ierr := sc.GetStatsOnlineIpList(ctx, &statscmd.GetStatsRequest{Name: statName})
		if ierr != nil {
			if code := status.Code(ierr); code == codes.Unimplemented || code == codes.NotFound {
				continue
			}
			return online, ierr
		}
		if len(ipResp.Ips) == 0 {
			continue
		}
		ips := make([]string, 0, len(ipResp.Ips))
		for ip := range ipResp.Ips {
			ips = append(ips, ip)
		}
		online[email] = ips
	}
	return online, nil
}
