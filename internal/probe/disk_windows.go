//go:build windows

package probe

func rootDiskUsage() (total, used uint64, pct float64) {
	return 0, 0, 0
}
