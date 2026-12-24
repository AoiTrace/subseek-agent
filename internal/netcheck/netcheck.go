package netcheck

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const defaultTimeoutMs = 5000

// Checker runs on-demand network inspections (CN 3-carrier ping, return routes,
// 24 streaming/AI/platform unlock checks, and GFW reachability checks).
// It runs zero background polling goroutines.
type Checker struct {
	HTTPClient           *http.Client
	DialContext          func(ctx context.Context, network, addr string) (net.Conn, error)
	TraceRoute           func(ctx context.Context, target string) ([]string, error)
	BaseURLOverride      map[string]string
	DefaultCNTargets     []protocol.CNPingTarget
	DefaultReturnTargets map[string]string
}

// NewChecker creates a stateless on-demand netcheck Checker.
func NewChecker() *Checker {
	return &Checker{
		DefaultCNTargets:     builtinCNTargets(),
		DefaultReturnTargets: builtinReturnTargets(),
	}
}

func (c *Checker) httpClient(timeout time.Duration) *http.Client {
	if c.HTTPClient != nil {
		cli := *c.HTTPClient
		cli.Timeout = timeout
		return &cli
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func (c *Checker) dialContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, network, addr)
	}
	d := &net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, network, addr)
}

// Run executes only the sections enabled in req and returns structured results.
func (c *Checker) Run(ctx context.Context, req protocol.ProbeNetcheckPayload) protocol.ProbeNetcheckResultPayload {
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if req.TimeoutMs <= 0 {
		timeout = time.Duration(defaultTimeoutMs) * time.Millisecond
	}
	res := protocol.ProbeNetcheckResultPayload{
		TaskID:    req.TaskID,
		CheckedAt: time.Now().UTC().Unix(),
	}
	if req.RunCNPing {
		targets := req.CNTargets
		if len(targets) == 0 {
			targets = c.DefaultCNTargets
		}
		res.CNPing = c.runCNPing(ctx, targets, req.PingSamples, timeout)
	}
	if req.RunReturnRoute {
		res.ReturnRoutes = c.runReturnRoutes(ctx, timeout)
	}
	if req.RunMediaUnlock {
		res.MediaUnlock = c.runMediaUnlock(ctx, req.UnlockItems, timeout)
	}
	if len(req.GFWTargets) > 0 {
		res.GFWChecks = c.runGFWChecks(ctx, req.GFWTargets, timeout)
	}
	return res
}
