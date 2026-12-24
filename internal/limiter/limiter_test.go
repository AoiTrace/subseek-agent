package limiter

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/xtls/xray-core/common/buf"
)

type discardBufWriter struct {
	n atomic.Int64
}

func (d *discardBufWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	d.n.Add(int64(mb.Len()))
	buf.ReleaseMulti(mb)
	return nil
}

func TestWrapVisionConnZeroCopyFastPath(t *testing.T) {
	reg := NewRegistry()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	if got := reg.WrapVisionConn("unlimited@example.com", c1); got != nil {
		t.Fatalf("expected nil for unlimited user (zero-copy splice), got %T", got)
	}

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "limited@example.com", SpeedLimitBPS: 64 * 1024},
	}, nil)
	got := reg.WrapVisionConn("limited@example.com", c1)
	if got == nil {
		t.Fatal("expected wrapped RateConn for limited user")
	}
	if _, ok := got.(*RateConn); !ok {
		t.Fatalf("expected *RateConn, got %T", got)
	}

	// Switch back to unlimited -> returns nil again!
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "limited@example.com", SpeedLimitBPS: 0},
	}, nil)
	if got2 := reg.WrapVisionConn("limited@example.com", c1); got2 != nil {
		t.Fatalf("expected nil after clearing limit, got %T", got2)
	}
}

func TestRateWriterAndRateConnThroughput(t *testing.T) {
	const rate = 64 * 1024      // 64 KB/s (burst = 16 KB)
	const total = 128 * 1024    // 128 KB -> ideal ~1.75s

	reg := NewRegistry()
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "u1", SpeedLimitBPS: rate},
	}, nil)

	dw := &discardBufWriter{}
	rw := NewRateWriter(context.Background(), dw, reg, "u1", true)

	start := time.Now()
	chunk := make([]byte, 32*1024)
	for sent := 0; sent < total; sent += len(chunk) {
		b := buf.NewWithSize(int32(len(chunk)))
		_, _ = b.Write(chunk)
		if err := rw.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("WriteMultiBuffer: %v", err)
		}
	}
	elapsed := time.Since(start)
	if elapsed < 1200*time.Millisecond || elapsed > 3200*time.Millisecond {
		t.Fatalf("RateWriter 128KB @ 64KB/s took %v (expected ~1.75s)", elapsed)
	}
	if dw.n.Load() != total {
		t.Fatalf("wrote %d bytes, want %d", dw.n.Load(), total)
	}

	// Test RateConn via net.Pipe.
	reg2 := NewRegistry()
	reg2.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "u2", SpeedLimitBPS: rate},
	}, nil)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	rc := reg2.WrapVisionConn("u2", client)

	readDone := make(chan int, 1)
	go func() {
		n, _ := io.Copy(io.Discard, server)
		readDone <- int(n)
	}()

	payload := bytes.Repeat([]byte("X"), total)
	cStart := time.Now()
	if _, err := rc.Write(payload); err != nil {
		t.Fatalf("RateConn.Write: %v", err)
	}
	cElapsed := time.Since(cStart)
	_ = rc.Close()
	gotBytes := <-readDone
	if gotBytes != total {
		t.Fatalf("RateConn transferred %d bytes, want %d", gotBytes, total)
	}
	if cElapsed < 1200*time.Millisecond || cElapsed > 3200*time.Millisecond {
		t.Fatalf("RateConn 128KB @ 64KB/s took %v (expected ~1.75s)", cElapsed)
	}
}

func TestDynamicRateHotSwitchAndTempExpiration(t *testing.T) {
	now := time.Unix(1700000000, 0)
	reg := NewRegistryWithClock(func() time.Time { return now })

	// Temp limit active for 30s.
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "temp", SpeedLimitBPS: 1024, TempUntilUnix: now.Unix() + 30},
	}, nil)
	if got := reg.EffectiveSpeedBPS("temp"); got != 1024 {
		t.Fatalf("expected active temp limit 1024, got %d", got)
	}
	// Advance past expiry -> unlimited (0).
	now = now.Add(31 * time.Second)
	if got := reg.EffectiveSpeedBPS("temp"); got != 0 {
		t.Fatalf("expected expired temp limit to revert to 0, got %d", got)
	}

	// Base + temp override.
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "override", SpeedLimitBPS: 100000, TempSpeedLimitBPS: 8192, TempUntilUnix: now.Unix() + 60},
	}, nil)
	if got := reg.EffectiveSpeedBPS("override"); got != 8192 {
		t.Fatalf("expected temp override 8192, got %d", got)
	}
	now = now.Add(61 * time.Second)
	if got := reg.EffectiveSpeedBPS("override"); got != 100000 {
		t.Fatalf("expected revert to base 100000, got %d", got)
	}

	// Unblock waiting caller immediately when switching limited -> unlimited.
	b := NewTokenBucket(1024)
	_ = b.WaitN(context.Background(), 1024)
	done := make(chan error, 1)
	go func() {
		done <- b.WaitN(context.Background(), 64*1024)
	}()
	time.Sleep(25 * time.Millisecond)
	b.SetRate(0)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetRate(0) did not immediately unblock waiter")
	}
}

func TestDeviceLimitAndOnlineIPKickOldestConcurrent(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	reg := NewRegistryWithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	// Device limit test under -race.
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "dev", DeviceLimit: 3},
	}, nil)
	var wg sync.WaitGroup
	var admitted, rejected atomic.Int32
	leases := make(chan *ConnLease, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := reg.AcquireConn("dev", "1.1.1.1:1234", nil)
			if err == nil {
				admitted.Add(1)
				leases <- l
			} else if err == ErrDeviceLimitExceeded {
				rejected.Add(1)
			}
		}()
	}
	wg.Wait()
	close(leases)
	if admitted.Load() != 3 || rejected.Load() != 17 {
		t.Fatalf("device_limit got admitted=%d rejected=%d, want 3/17", admitted.Load(), rejected.Load())
	}
	for l := range leases {
		l.Release()
	}

	// Online IP limit reject mode.
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "rej", OnlineIPLimit: 2, IPExceedAction: "reject"},
	}, nil)
	l1, err := reg.AcquireConn("rej", "1.1.1.1:1000", nil)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := reg.AcquireConn("rej", "2.2.2.2:1000", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.AcquireConn("rej", "3.3.3.3:1000", nil); err != ErrOnlineIPLimitExceeded {
		t.Fatalf("expected ErrOnlineIPLimitExceeded, got %v", err)
	}
	l1.Release()
	l2.Release()

	// Online IP limit kick_oldest mode (including synchronous Release inside closeFn!).
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "kick", OnlineIPLimit: 2, IPExceedAction: "kick_oldest"},
	}, nil)
	var kicked1, kicked2 atomic.Int32
	var lease1a, lease1b *ConnLease
	lease1a, err = reg.AcquireConn("kick", "10.0.0.1:1000", func() {
		kicked1.Add(1)
		lease1a.Release() // verify no deadlock on re-entrant release
	})
	if err != nil {
		t.Fatal(err)
	}
	lease1b, err = reg.AcquireConn("kick", "10.0.0.1:1001", func() {
		kicked1.Add(1)
		lease1b.Release()
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	lease2, err := reg.AcquireConn("kick", "10.0.0.2:2000", func() { kicked2.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	lease3, err := reg.AcquireConn("kick", "10.0.0.3:3000", nil)
	if err != nil {
		t.Fatalf("kick_oldest should admit 3rd IP, got %v", err)
	}
	if kicked1.Load() != 2 || kicked2.Load() != 0 {
		t.Fatalf("expected both conns of oldest IP kicked (got %d/%d)", kicked1.Load(), kicked2.Load())
	}
	reg.AddUp("kick", 4096)
	reg.AddDown("kick", 8192)
	snaps := reg.SnapshotAndReset(now)
	var found *protocol.UserTrafficDelta
	for i := range snaps {
		if snaps[i].Email == "kick" {
			found = &snaps[i]
		}
	}
	if found == nil || found.UpBytes != 4096 || found.DownBytes != 8192 || found.ActiveConns != 2 || len(found.OnlineIPs) != 2 {
		t.Fatalf("unexpected snapshot: %+v", found)
	}
	lease2.Release()
	lease3.Release()
}
