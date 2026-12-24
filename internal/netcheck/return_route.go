package netcheck

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

var hopTokenRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func builtinReturnTargets() map[string]string {
	return map[string]string{
		"CT": "202.96.209.133",
		"CU": "202.106.0.20",
		"CM": "221.130.33.52",
	}
}

// ClassifyReturnRoute classifies a Chinese carrier return path from hop IPs or ASN markers.
func ClassifyReturnRoute(carrier string, hops []string) protocol.ReturnRouteResult {
	c := strings.ToUpper(strings.TrimSpace(carrier))
	res := protocol.ReturnRouteResult{
		Carrier:     c,
		RouteCode:   "BGP_DIRECT",
		RouteLabel:  "直连 BGP / 未知路由",
		HopsSummary: append([]string(nil), hops...),
	}
	if len(hops) == 0 {
		return res
	}

	var hasCN2, has163, has9929, has4837, hasCMIN2, hasCMI bool
	for _, h := range hops {
		u := strings.ToUpper(strings.TrimSpace(h))
		switch {
		case strings.Contains(u, "AS4809") || strings.HasPrefix(u, "59.43."):
			hasCN2 = true
		case strings.Contains(u, "AS4134") || strings.HasPrefix(u, "202.97."):
			has163 = true
		case strings.Contains(u, "AS9929") || strings.HasPrefix(u, "218.105.") || strings.HasPrefix(u, "210.51."):
			has9929 = true
		case strings.Contains(u, "AS4837") || strings.HasPrefix(u, "219.158."):
			has4837 = true
		case strings.Contains(u, "AS58807") || strings.Contains(u, "CMIN2") || strings.HasPrefix(u, "223.120.19."):
			hasCMIN2 = true
		case strings.Contains(u, "AS58453") || strings.HasPrefix(u, "223.120.") || strings.HasPrefix(u, "221.183."):
			hasCMI = true
		}
	}

	switch {
	case hasCN2 && !has163:
		res.RouteCode = "CN2_GIA"
		res.RouteLabel = "电信 CN2 GIA (AS4809)"
		res.ASN = "AS4809"
	case hasCN2 && has163:
		res.RouteCode = "CN2_GT"
		res.RouteLabel = "电信 CN2 GT (AS4809/AS4134)"
		res.ASN = "AS4809"
	case has9929:
		res.RouteCode = "CU_9929"
		res.RouteLabel = "联通 9929 精品 (AS9929)"
		res.ASN = "AS9929"
	case hasCMIN2:
		res.RouteCode = "CM_CMIN2"
		res.RouteLabel = "移动 CMIN2 精品 (AS58807)"
		res.ASN = "AS58807"
	case has163:
		res.RouteCode = "163"
		res.RouteLabel = "电信 163 骨干 (AS4134)"
		res.ASN = "AS4134"
	case has4837:
		res.RouteCode = "CU_4837"
		res.RouteLabel = "联通 4837 普通 (AS4837)"
		res.ASN = "AS4837"
	case hasCMI:
		res.RouteCode = "CM_CMI"
		res.RouteLabel = "移动 CMI 骨干 (AS58453)"
		res.ASN = "AS58453"
	}
	return res
}

func (c *Checker) runReturnRoutes(ctx context.Context, timeout time.Duration) []protocol.ReturnRouteResult {
	carriers := []string{"CT", "CU", "CM"}
	targets := c.DefaultReturnTargets
	if len(targets) == 0 {
		targets = builtinReturnTargets()
	}
	out := make([]protocol.ReturnRouteResult, len(carriers))
	var wg sync.WaitGroup
	for i, carrier := range carriers {
		wg.Add(1)
		go func(idx int, car string) {
			defer wg.Done()
			tgt := strings.TrimSpace(targets[car])
			if tgt == "" {
				out[idx] = ClassifyReturnRoute(car, nil)
				out[idx].Error = "no return route target configured"
				return
			}
			tctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			traceFn := c.TraceRoute
			if traceFn == nil {
				traceFn = defaultTraceRoute
			}
			hops, err := traceFn(tctx, tgt)
			rr := ClassifyReturnRoute(car, hops)
			if err != nil {
				rr.Error = err.Error()
			}
			out[idx] = rr
		}(i, carrier)
	}
	wg.Wait()
	return out
}

func defaultTraceRoute(ctx context.Context, target string) ([]string, error) {
	ip := net.ParseIP(strings.TrimSpace(target))
	if ip == nil {
		return nil, &net.AddrError{Err: "return route target must be literal IP", Addr: target}
	}
	bin, err := exec.LookPath("traceroute")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, bin, "-n", "-w", "1", "-q", "1", "-m", "18", ip.String()).Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var hops []string
	seen := make(map[string]struct{})
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		match := hopTokenRe.FindString(line)
		if match == "" || match == ip.String() {
			continue
		}
		if _, dup := seen[match]; dup {
			continue
		}
		seen[match] = struct{}{}
		hops = append(hops, match)
		if len(hops) >= 18 {
			break
		}
	}
	return hops, nil
}
