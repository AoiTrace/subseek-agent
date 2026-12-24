package netcheck

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/linktest"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	defaultCNPingSamples = 5
	maxCNPingSamples     = 20
	maxCNPingWorkers     = 12
)

func builtinCNTargets() []protocol.CNPingTarget {
	return []protocol.CNPingTarget{
		{ID: "sh-ct", Province: "上海", Carrier: "CT", Host: "202.96.209.133", Port: 53},
		{ID: "gd-ct", Province: "广东", Carrier: "CT", Host: "202.96.128.86", Port: 53},
		{ID: "bj-cu", Province: "北京", Carrier: "CU", Host: "202.106.0.20", Port: 53},
		{ID: "sh-cu", Province: "上海", Carrier: "CU", Host: "210.22.70.3", Port: 53},
		{ID: "bj-cm", Province: "北京", Carrier: "CM", Host: "221.130.33.52", Port: 53},
		{ID: "gd-cm", Province: "广东", Carrier: "CM", Host: "211.136.192.6", Port: 53},
	}
}

func (c *Checker) runCNPing(ctx context.Context, targets []protocol.CNPingTarget, samples int, timeout time.Duration) []protocol.CNPingResult {
	if samples <= 0 {
		samples = defaultCNPingSamples
	}
	if samples > maxCNPingSamples {
		samples = maxCNPingSamples
	}
	out := make([]protocol.CNPingResult, len(targets))
	if len(targets) == 0 {
		return out
	}

	workers := len(targets)
	if workers > maxCNPingWorkers {
		workers = maxCNPingWorkers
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
				out[idx] = c.probeCNTarget(ctx, targets[idx], samples, timeout)
			}
		}()
	}
	wg.Wait()
	return out
}

func (c *Checker) probeCNTarget(ctx context.Context, t protocol.CNPingTarget, samples int, timeout time.Duration) protocol.CNPingResult {
	res := protocol.CNPingResult{
		ID:       t.ID,
		Province: t.Province,
		Carrier:  strings.ToUpper(strings.TrimSpace(t.Carrier)),
	}
	host := strings.TrimSpace(t.Host)
	port := t.Port
	if port <= 0 || port > 65535 {
		port = 80
	}
	if host == "" {
		res.LossPct = 100
		res.Error = "empty anchor host"
		return res
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rtts := make([]float64, 0, samples)
	var lastErr error
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		conn, err := c.dialContext(pctx, "tcp", addr, timeout)
		elapsed := time.Since(start)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.Close()
		rtts = append(rtts, float64(elapsed.Microseconds())/1000.0)
	}
	res.MinMs, res.AvgMs, res.P50Ms, res.P95Ms, res.JitterMs, res.LossPct = linktest.ComputeRTTStats(rtts, samples)
	if len(rtts) == 0 && lastErr != nil {
		res.Error = lastErr.Error()
	}
	return res
}
