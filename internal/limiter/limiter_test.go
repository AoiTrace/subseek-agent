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

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "limited@example.com", SpeedLimitBPS: 0},
	}, nil)
	if got2 := reg.WrapVisionConn("limited@example.com", c1); got2 != nil {
		t.Fatalf("expected nil after clearing limit, got %T", got2)
	}
}

func TestRateWriterHotMidConnectionLimitAndUnlimitedPeak(t *testing.T) {
	const rate = 64 * 1024
	const total = 128 * 1024

	reg := NewRegistry()
	dw := &discardBufWriter{}
	// Connection opens BEFORE any speed limit policy exists!
	rw := NewRateWriter(context.Background(), dw, reg, "hotuser", "", true)

	// 1. Unlimited fast path: 64 KB completes near-instantly AND records peak BPS.
	startFast := time.Now()
	b0 := buf.NewWithSize(32 * 1024)
	_, _ = b0.Write(make([]byte, 32*1024))
	if err := rw.WriteMultiBuffer(buf.MultiBuffer{b0}); err != nil {
		t.Fatal(err)
	}
	if time.Since(startFast) > 100*time.Millisecond {
		t.Fatalf("unlimited fast path unexpectedly slow: %v", time.Since(startFast))
	}
	snaps := reg.SnapshotAndReset(time.Now())
	if len(snaps) != 1 || snaps[0].UpBytes != 32*1024 || snaps[0].PeakUpBPS < 32*1024 {
		t.Fatalf("expected unlimited peak/byte accounting, got %+v", snaps)
	}

	// 2. Push 64 KB/s MID-CONNECTION -> the very same open RateWriter throttles immediately!
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "hotuser", SpeedLimitBPS: rate},
	}, nil)
	startSlow := time.Now()
	chunk := make([]byte, 32*1024)
	for sent := 0; sent < total; sent += len(chunk) {
		b := buf.NewWithSize(int32(len(chunk)))
		_, _ = b.Write(chunk)
		if err := rw.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(startSlow)
	if elapsed < 1200*time.Millisecond || elapsed > 3200*time.Millisecond {
		t.Fatalf("mid-connection hot limit took %v (expected ~1.75s)", elapsed)
	}
}

func TestRateWriterAndRateConnThroughput(t *testing.T) {
	const rate = 64 * 1024
	const total = 128 * 1024

	reg := NewRegistry()
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "u1", SpeedLimitBPS: rate},
	}, nil)
	dw := &discardBufWriter{}
	rw := NewRateWriter(context.Background(), dw, reg, "u1", "", true)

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

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "temp", SpeedLimitBPS: 1024, TempUntilUnix: now.Unix() + 30},
	}, nil)
	if got := reg.EffectiveSpeedBPS("temp"); got != 1024 {
		t.Fatalf("expected active temp limit 1024, got %d", got)
	}
	now = now.Add(31 * time.Second)
	if got := reg.EffectiveSpeedBPS("temp"); got != 1024 {
		t.Fatalf("expected expired legacy temp limit to restore base 1024, got %d", got)
	}

	const mbps50 = 50 * 1024 * 1024 / 8
	const mbps5 = 5 * 1024 * 1024 / 8
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "temp50to5", SpeedLimitBPS: mbps50, TempSpeedLimitBPS: mbps5, TempUntilUnix: now.Unix() + 60},
	}, nil)
	if got := reg.EffectiveSpeedBPS("temp50to5"); got != mbps5 {
		t.Fatalf("expected active temp override %d, got %d", mbps5, got)
	}
	now = now.Add(61 * time.Second)
	if got := reg.EffectiveSpeedBPS("temp50to5"); got != mbps50 {
		t.Fatalf("expected revert to base %d, got %d", mbps50, got)
	}

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "baseStricter", SpeedLimitBPS: mbps5, TempSpeedLimitBPS: mbps50, TempUntilUnix: now.Unix() + 60},
	}, nil)
	if got := reg.EffectiveSpeedBPS("baseStricter"); got != mbps5 {
		t.Fatalf("expected stricter base %d to win over looser temp %d, got %d", mbps5, mbps50, got)
	}
	now = now.Add(61 * time.Second)
	if got := reg.EffectiveSpeedBPS("baseStricter"); got != mbps5 {
		t.Fatalf("expected base %d after expiry, got %d", mbps5, got)
	}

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

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "kick", OnlineIPLimit: 2, IPExceedAction: "kick_oldest"},
	}, nil)
	var kicked1, kicked2 atomic.Int32
	var lease1a, lease1b *ConnLease
	lease1a, err = reg.AcquireConn("kick", "10.0.0.1:1000", func() {
		kicked1.Add(1)
		lease1a.Release()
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
	if found == nil || found.UpBytes != 4096 || found.DownBytes != 8192 || found.ActiveConns != 2 || len(found.OnlineIPs) != 2 || found.OnlineIPs[0] != "10.0.0.2" || len(found.OnlineIPDetails) != 2 {
		t.Fatalf("unexpected snapshot: %+v", found)
	}
	if reg.OnlineUsersCount() != 1 {
		t.Fatalf("expected OnlineUsersCount=1, got %d", reg.OnlineUsersCount())
	}
	lease2.Release()
	lease3.Release()
}

type staticBufReader struct {
	payload []byte
	done    bool
}

func (r *staticBufReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.done {
		return nil, io.EOF
	}
	r.done = true
	b := buf.NewWithSize(int32(len(r.payload)))
	_, _ = b.Write(r.payload)
	return buf.MultiBuffer{b}, nil
}

func TestSplitCompositeEmail(t *testing.T) {
	cases := []struct {
		raw       string
		wantTag   string
		wantEmail string
	}{
		{"vless-1x::alice@example.com", "vless-1x", "alice@example.com"},
		{"  vmess-2x :: alice@example.com  ", "vmess-2x", "alice@example.com"},
		{"alice@example.com", "", "alice@example.com"},
		{"::alice@example.com", "", "::alice@example.com"},
		{"  alice@example.com  ", "", "alice@example.com"},
		{"", "", ""},
	}
	for _, tc := range cases {
		gotTag, gotEmail := SplitCompositeEmail(tc.raw)
		if gotTag != tc.wantTag || gotEmail != tc.wantEmail {
			t.Fatalf("SplitCompositeEmail(%q) = (%q, %q), want (%q, %q)", tc.raw, gotTag, gotEmail, tc.wantTag, tc.wantEmail)
		}
	}
}

func TestDualKeyInboundAccountingAndSharedLimits(t *testing.T) {
	now := time.Unix(1700001000, 0)
	var mu sync.Mutex
	reg := NewRegistryWithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	// Policy pushed using composite email must still normalize to baseEmail.
	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "vless-1x::alice@subseek", DeviceLimit: 2, OnlineIPLimit: 2, IPExceedAction: "kick_oldest"},
	}, nil)

	// Shared TokenBucket across plain and composite identifiers.
	bBase := reg.GetBucket("alice@subseek")
	b1 := reg.GetBucket("vless-1x::alice@subseek")
	b2 := reg.GetBucket("vmess-2x::alice@subseek")
	if bBase != b1 || b1 != b2 {
		t.Fatal("expected single shared TokenBucket across all inbounds for baseEmail")
	}

	// Shared DeviceLimit (2) and OnlineIPLimit (2, kick_oldest) across two inbounds.
	var kicked1 atomic.Int32
	var l1 *ConnLease
	var err error
	l1, err = reg.AcquireConnWithInbound("alice@subseek", "vless-1x", "10.0.0.1:1001", func() {
		kicked1.Add(1)
		l1.Release()
	})
	if err != nil {
		t.Fatalf("acquire vless-1x conn: %v", err)
	}
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()
	l2, err := reg.AcquireConnWithInbound("vmess-2x::alice@subseek", "", "10.0.0.2:2002", nil)
	if err != nil {
		t.Fatalf("acquire vmess-2x conn: %v", err)
	}

	// Same IP on a 3rd connection must be rejected by shared DeviceLimit=2.
	if _, err := reg.AcquireConnWithInbound("alice@subseek", "vless-1x", "10.0.0.2:2003", nil); err != ErrDeviceLimitExceeded {
		t.Fatalf("expected shared ErrDeviceLimitExceeded, got %v", err)
	}

	// A 3rd IP must evict the oldest IP (10.0.0.1 on vless-1x) and admit on vmess-2x.
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()
	l3, err := reg.AcquireConnWithInbound("alice@subseek", "vmess-2x", "10.0.0.3:3003", nil)
	if err != nil {
		t.Fatalf("expected kick_oldest across inbounds to succeed, got %v", err)
	}
	if kicked1.Load() != 1 {
		t.Fatalf("expected oldest vless-1x conn kicked, got %d", kicked1.Load())
	}

	// Online-only snapshot (before any bytes transferred) must not drop active conn/IPs.
	onlineOnly := reg.SnapshotAndReset(now)
	if len(onlineOnly) != 1 || onlineOnly[0].Email != "alice@subseek" || onlineOnly[0].InboundTag != "vmess-2x" || onlineOnly[0].ActiveConns != 2 || len(onlineOnly[0].OnlineIPs) != 2 {
		t.Fatalf("unexpected online-only snapshot: %+v", onlineOnly)
	}

	// Concurrent uplink & downlink across both inbounds using RateWriter & RateReader.
	// Explicit inboundTag must take precedence over embedded tag in raw email.
	var wg sync.WaitGroup
	writeN := func(email, tag string, isUp bool, sz int) {
		defer wg.Done()
		dw := &discardBufWriter{}
		rw := NewRateWriter(context.Background(), dw, reg, email, tag, isUp)
		b := buf.NewWithSize(int32(sz))
		_, _ = b.Write(make([]byte, sz))
		if err := rw.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Errorf("WriteMultiBuffer(%s,%s): %v", email, tag, err)
		}
	}
	readN := func(email, tag string, isUp bool, sz int) {
		defer wg.Done()
		rr := NewRateReader(context.Background(), &staticBufReader{payload: make([]byte, sz)}, reg, email, tag, isUp)
		mb, err := rr.ReadMultiBuffer()
		if err != nil {
			t.Errorf("ReadMultiBuffer(%s,%s): %v", email, tag, err)
			return
		}
		buf.ReleaseMulti(mb)
	}

	for i := 0; i < 8; i++ {
		wg.Add(4)
		go writeN("wrong::alice@subseek", "vless-1x", true, 1000)
		go readN("vless-1x::alice@subseek", "", false, 2000)
		go writeN("vmess-2x::alice@subseek", "", true, 3000)
		go readN("alice@subseek", "vmess-2x", false, 4000)
	}
	wg.Wait()

	snaps := reg.SnapshotAndReset(now)
	if len(snaps) != 2 {
		t.Fatalf("expected 2 per-inbound deltas, got %+v", snaps)
	}
	if snaps[0].Email != "alice@subseek" || snaps[0].InboundTag != "vless-1x" ||
		snaps[0].UpBytes != 8000 || snaps[0].DownBytes != 16000 ||
		snaps[0].PeakUpBPS != 8000 || snaps[0].PeakDownBPS != 16000 ||
		snaps[0].ActiveConns != 0 {
		t.Fatalf("unexpected vless-1x delta: %+v", snaps[0])
	}
	if snaps[1].Email != "alice@subseek" || snaps[1].InboundTag != "vmess-2x" ||
		snaps[1].UpBytes != 24000 || snaps[1].DownBytes != 32000 ||
		snaps[1].PeakUpBPS != 24000 || snaps[1].PeakDownBPS != 32000 ||
		snaps[1].ActiveConns != 2 {
		t.Fatalf("unexpected vmess-2x delta: %+v", snaps[1])
	}

	l2.Release()
	l3.Release()
	if reg.TotalActiveConns() != 0 {
		t.Fatalf("expected 0 active conns after release, got %d", reg.TotalActiveConns())
	}
}

func TestWrapVisionConnCompositeEmailSharedBucketAndTag(t *testing.T) {
	reg := NewRegistry()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Unlimited user still takes zero-copy fast path even with composite tag.
	if got := reg.WrapVisionConn("vision-1x::alice@subseek", c1); got != nil {
		t.Fatalf("expected nil for unlimited composite user, got %T", got)
	}

	reg.ApplyPolicies(false, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 512 * 1024},
	}, nil)

	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()

	rc1 := reg.WrapVisionConn("vision-1x::alice@subseek", a1)
	rc2 := reg.WrapVisionConn("vision-2x::alice@subseek", b1)
	if rc1 == nil || rc2 == nil {
		t.Fatal("expected wrapped RateConn for limited user across both Vision inbounds")
	}
	r1, ok1 := rc1.(*RateConn)
	r2, ok2 := rc2.(*RateConn)
	if !ok1 || !ok2 {
		t.Fatalf("expected *RateConn, got %T and %T", rc1, rc2)
	}
	if r1.user != r2.user || r1.user.bucket != r2.user.bucket {
		t.Fatal("expected both Vision connections to share the same userState and TokenBucket")
	}

	drain := func(c net.Conn, done chan struct{}) {
		defer close(done)
		_, _ = io.Copy(io.Discard, c)
	}
	d1 := make(chan struct{})
	d2 := make(chan struct{})
	go drain(a2, d1)
	go drain(b2, d2)

	if _, err := rc1.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	if _, err := rc2.Write(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	_ = rc1.Close()
	_ = rc2.Close()
	<-d1
	<-d2

	snaps := reg.SnapshotAndReset(time.Now())
	if len(snaps) != 2 {
		t.Fatalf("expected 2 vision inbound deltas, got %+v", snaps)
	}
	if snaps[0].Email != "alice@subseek" || snaps[0].InboundTag != "vision-1x" || snaps[0].DownBytes != 1024 {
		t.Fatalf("unexpected vision-1x delta: %+v", snaps[0])
	}
	if snaps[1].Email != "alice@subseek" || snaps[1].InboundTag != "vision-2x" || snaps[1].DownBytes != 2048 {
		t.Fatalf("unexpected vision-2x delta: %+v", snaps[1])
	}
}
