//go:build !windows

package probe

import "syscall"

func rootDiskUsage() (total, used uint64, pct float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Bsize > 0 {
		total = st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		if total >= free {
			used = total - free
		}
		if total > 0 {
			pct = float64(used) * 100.0 / float64(total)
		}
	}
	return total, used, pct
}
