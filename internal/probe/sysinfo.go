package probe

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

type cpuSample struct {
	idle  uint64
	total uint64
}

// Collector reads native Linux /proc metrics with delta CPU% calculation.
type Collector struct {
	mu      sync.Mutex
	prevCPU *cpuSample
	hasNIC  bool
	prevRx  uint64
	prevTx  uint64
}

// NewCollector creates a system metrics collector.
func NewCollector() *Collector {
	return &Collector{}
}

// Collect reads /proc/stat, /proc/meminfo, /proc/loadavg, /proc/uptime,
// /proc/net/dev (filtering virtual NICs), and root filesystem usage.
func (c *Collector) Collect() protocol.SystemMetrics {
	var m protocol.SystemMetrics

	if data, err := os.ReadFile("/proc/stat"); err == nil {
		if sample, ok := ParseProcStat(string(data)); ok {
			c.mu.Lock()
			if c.prevCPU != nil {
				dTotal := sample.total - c.prevCPU.total
				dIdle := sample.idle - c.prevCPU.idle
				if dTotal > 0 {
					m.CPUPercent = float64(dTotal-dIdle) * 100.0 / float64(dTotal)
				}
			}
			c.prevCPU = &sample
			c.mu.Unlock()
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		total, avail := ParseProcMeminfo(string(data))
		m.MemTotalB = total
		if total >= avail {
			m.MemUsedB = total - avail
		}
		if total > 0 {
			m.MemPercent = float64(m.MemUsedB) * 100.0 / float64(total)
		}
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		m.Load1, m.Load5, m.Load15 = ParseProcLoadavg(string(data))
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil && f >= 0 {
				m.UptimeSec = uint64(f)
			}
		}
	}

	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		m.NetRxBytes, m.NetTxBytes = ParseProcNetDev(string(data))
		c.mu.Lock()
		if c.hasNIC {
			if m.NetRxBytes >= c.prevRx {
				m.NICDeltaRx = int64(m.NetRxBytes - c.prevRx)
			}
			if m.NetTxBytes >= c.prevTx {
				m.NICDeltaTx = int64(m.NetTxBytes - c.prevTx)
			}
		}
		c.prevRx = m.NetRxBytes
		c.prevTx = m.NetTxBytes
		c.hasNIC = true
		c.mu.Unlock()
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Bsize > 0 {
		m.DiskTotalB = st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		if m.DiskTotalB >= free {
			m.DiskUsedB = m.DiskTotalB - free
		}
		if m.DiskTotalB > 0 {
			m.DiskPercent = float64(m.DiskUsedB) * 100.0 / float64(m.DiskTotalB)
		}
	}

	return m
}

// ParseProcStat extracts aggregate (idle, total) jiffies from /proc/stat.
func ParseProcStat(content string) (cpuSample, bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		if len(fields) < 4 {
			return cpuSample{}, false
		}
		var vals []uint64
		for _, f := range fields {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuSample{}, false
			}
			vals = append(vals, v)
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		return cpuSample{idle: idle, total: total}, true
	}
	return cpuSample{}, false
}

// ParseProcMeminfo returns (MemTotalBytes, MemAvailableBytes).
func ParseProcMeminfo(content string) (uint64, uint64) {
	var totalKB, availKB, freeKB, buffersKB, cachedKB uint64
	hasAvail := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
			hasAvail = true
		case "MemFree:":
			freeKB = v
		case "Buffers:":
			buffersKB = v
		case "Cached:":
			cachedKB = v
		}
	}
	if !hasAvail {
		availKB = freeKB + buffersKB + cachedKB
	}
	return totalKB * 1024, availKB * 1024
}

// ParseProcLoadavg returns (load1, load5, load15).
func ParseProcLoadavg(content string) (float64, float64, float64) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

// IsVirtualNIC filters loopback and container/tunnel virtual interfaces.
func IsVirtualNIC(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	prefixes := []string{
		"docker", "veth", "tun", "tap", "br-", "virbr", "wg", "cni", "flannel", "dummy", "zt", "tailscale",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ParseProcNetDev sums RX and TX bytes across physical NICs only.
func ParseProcNetDev(content string) (rxTotal, txTotal uint64) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if IsVirtualNIC(iface) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		rxTotal += rx
		txTotal += tx
	}
	return rxTotal, txTotal
}
