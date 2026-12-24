package netcheck

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const maxGFWWorkers = 16

func (c *Checker) runGFWChecks(ctx context.Context, targets []protocol.GFWTarget, timeout time.Duration) []protocol.GFWCheckResult {
	out := make([]protocol.GFWCheckResult, len(targets))
	if len(targets) == 0 {
		return out
	}
	workers := len(targets)
	if workers > maxGFWWorkers {
		workers = maxGFWWorkers
	}
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				out[idx] = c.checkOneGFW(ctx, targets[idx], timeout)
			}
		}()
	}
	wg.Wait()
	return out
}

func (c *Checker) checkOneGFW(ctx context.Context, t protocol.GFWTarget, timeout time.Duration) protocol.GFWCheckResult {
	res := protocol.GFWCheckResult{
		NodeKey: t.NodeKey,
		Host:    strings.TrimSpace(t.Host),
		Port:    t.Port,
	}
	if res.Host == "" || t.Port < 1 || t.Port > 65535 {
		res.Error = "invalid host or port"
		return res
	}
	addr := net.JoinHostPort(res.Host, strconv.Itoa(t.Port))
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := c.dialContext(pctx, "tcp", addr, timeout)
	if err != nil {
		res.LatencyMs = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer conn.Close()

	if strings.EqualFold(strings.TrimSpace(t.Protocol), "tls") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         res.Host,
			InsecureSkipVerify: true, // Reachability check only, matches TCP/TLS probe intent.
		})
		if herr := tlsConn.HandshakeContext(pctx); herr != nil {
			res.LatencyMs = time.Since(start).Milliseconds()
			res.Error = herr.Error()
			return res
		}
		_ = tlsConn.Close()
	}

	res.Reachable = true
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}
