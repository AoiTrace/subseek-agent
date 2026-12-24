package linktest

import (
	"context"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	defaultHopSamples     = 4
	maxHopSamples         = 30
	defaultHopTimeoutMs   = 2000
	maxHopProbeWorkers    = 16
	minHopTimeout         = 100 * time.Millisecond
	maxHopTimeout         = 15 * time.Second
)

// ComputeRTTStats computes min, avg, p50, p95, jitter (mean abs consecutive diff),
// and packet loss percentage from successful RTT samples (in milliseconds).
func ComputeRTTStats(rtts []float64, totalSamples int) (minMs, avgMs, p50Ms, p95Ms, jitterMs, lossPct float64) {
	if totalSamples <= 0 {
		totalSamples = len(rtts)
	}
	if totalSamples == 0 {
		return 0, 0, 0, 0, 0, 100
	}
	if len(rtts) == 0 {
		return 0, 0, 0, 0, 0, 100
	}
	lossPct = round2(float64(totalSamples-len(rtts)) * 100.0 / float64(totalSamples))

	var sum float64
	for _, v := range rtts {
		sum += v
	}
	avgMs = round2(sum / float64(len(rtts)))

	if len(rtts) >= 2 {
		var diffSum float64
		for i := 1; i < len(rtts); i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		jitterMs = round2(diffSum / float64(len(rtts)-1))
	}

	sorted := make([]float64, len(rtts))
	copy(sorted, rtts)
	sort.Float64s(sorted)
	minMs = round2(sorted[0])
	p50Ms = round2(percentile(sorted, 0.50))
	p95Ms = round2(percentile(sorted, 0.95))
	return minMs, avgMs, p50Ms, p95Ms, jitterMs, lossPct
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := p * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ProbeHops concurrently measures TCP handshake RTT statistics for each target hop.
func ProbeHops(ctx context.Context, req protocol.ForwardHopProbePayload) protocol.ForwardHopProbeResultPayload {
	samples := req.Samples
	if samples <= 0 {
		samples = defaultHopSamples
	}
	if samples > maxHopSamples {
		samples = maxHopSamples
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if req.TimeoutMs <= 0 {
		timeout = time.Duration(defaultHopTimeoutMs) * time.Millisecond
	}
	if timeout < minHopTimeout {
		timeout = minHopTimeout
	}
	if timeout > maxHopTimeout {
		timeout = maxHopTimeout
	}

	results := make([]protocol.HopProbeResult, len(req.Targets))
	if len(req.Targets) == 0 {
		return protocol.ForwardHopProbeResultPayload{TaskID: req.TaskID, Results: results}
	}

	workers := len(req.Targets)
	if workers > maxHopProbeWorkers {
		workers = maxHopProbeWorkers
	}
	jobs := make(chan int, len(req.Targets))
	for i := range req.Targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = probeSingleHop(ctx, req.Targets[idx], samples, timeout)
			}
		}()
	}
	wg.Wait()

	return protocol.ForwardHopProbeResultPayload{
		TaskID:  req.TaskID,
		Results: results,
	}
}

func probeSingleHop(ctx context.Context, tgt protocol.HopProbeTarget, samples int, timeout time.Duration) protocol.HopProbeResult {
	res := protocol.HopProbeResult{
		HopID: tgt.HopID,
		Host:  strings.TrimSpace(tgt.Host),
		Port:  tgt.Port,
	}
	if res.Host == "" || tgt.Port < 1 || tgt.Port > 65535 {
		res.LossPct = 100
		res.Error = "invalid hop host or port"
		return res
	}
	proto := strings.ToLower(strings.TrimSpace(tgt.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" {
		res.LossPct = 100
		res.Error = fmt.Sprintf("unsupported hop probe protocol %q", tgt.Protocol)
		return res
	}

	addr := net.JoinHostPort(res.Host, strconv.Itoa(tgt.Port))
	dialer := &net.Dialer{Timeout: timeout}
	rtts := make([]float64, 0, samples)
	var lastErr error
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		conn, err := dialer.DialContext(pctx, "tcp", addr)
		elapsed := time.Since(start)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.Close()
		rtts = append(rtts, float64(elapsed.Microseconds())/1000.0)
	}

	res.MinMs, res.AvgMs, res.P50Ms, res.P95Ms, res.JitterMs, res.LossPct = ComputeRTTStats(rtts, samples)
	if len(rtts) > 0 {
		res.OK = true
	} else if lastErr != nil {
		res.Error = lastErr.Error()
	}
	return res
}
