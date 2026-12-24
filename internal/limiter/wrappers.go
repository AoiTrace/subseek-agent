package limiter

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

// RateWriter implements xray common/buf.Writer with hot mid-connection throttling
// and lock-free-friendly unlimited fast-path accounting.
// When effective rate <= 0, bytes & 1s peak BPS are recorded and MultiBuffer passes
// directly to inner without entering TokenBucket.WaitN.
type RateWriter struct {
	ctx      context.Context
	inner    buf.Writer
	user     *userState
	flow     *inboundFlow
	isUplink bool
	nowFn    func() time.Time
}

// NewRateWriter wraps an xray buf.Writer for the given (email, inboundTag) and direction.
// Composite "<inboundTag>::<email>" identifiers are decoded automatically; an explicit
// non-empty inboundTag takes precedence over the tag embedded in email.
func NewRateWriter(ctx context.Context, inner buf.Writer, reg *Registry, email, inboundTag string, isUplink bool) *RateWriter {
	if ctx == nil {
		ctx = context.Background()
	}
	tag, baseEmail := resolveEmailAndTag(email, inboundTag)
	user := reg.getOrCreateUser(baseEmail)
	return &RateWriter{
		ctx:      ctx,
		inner:    inner,
		user:     user,
		flow:     user.getOrCreateFlow(tag),
		isUplink: isUplink,
		nowFn:    reg.nowFn,
	}
}

// WriteMultiBuffer dynamically checks the user's live speed policy on every write:
// unlimited -> records bytes/peak and passes straight through;
// limited   -> paces through TokenBucket immediately (works mid-connection!).
func (w *RateWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	size := mb.Len()
	if size > 0 {
		now := w.nowFn()
		rate := w.user.effectiveRate(now)
		if rate > 0 {
			if err := w.user.bucket.WaitN(w.ctx, int(size)); err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
			now = w.nowFn()
		}
		if w.isUplink {
			w.flow.recordUp(int64(size), now)
		} else {
			w.flow.recordDown(int64(size), now)
		}
	}
	return w.inner.WriteMultiBuffer(mb)
}

// Close forwards closure to the underlying writer if it implements common.Closable.
func (w *RateWriter) Close() error {
	return common.Close(w.inner)
}

// Interrupt forwards interruption to the underlying writer if supported.
func (w *RateWriter) Interrupt() {
	common.Interrupt(w.inner)
}

// RateReader implements xray common/buf.Reader and buf.TimeoutReader with hot
// mid-connection throttling and unlimited fast-path peak/byte accounting.
type RateReader struct {
	ctx      context.Context
	inner    buf.Reader
	user     *userState
	flow     *inboundFlow
	isUplink bool
	nowFn    func() time.Time
}

// NewRateReader wraps an xray buf.Reader for the given (email, inboundTag) and direction.
// Composite "<inboundTag>::<email>" identifiers are decoded automatically; an explicit
// non-empty inboundTag takes precedence over the tag embedded in email.
func NewRateReader(ctx context.Context, inner buf.Reader, reg *Registry, email, inboundTag string, isUplink bool) *RateReader {
	if ctx == nil {
		ctx = context.Background()
	}
	tag, baseEmail := resolveEmailAndTag(email, inboundTag)
	user := reg.getOrCreateUser(baseEmail)
	return &RateReader{
		ctx:      ctx,
		inner:    inner,
		user:     user,
		flow:     user.getOrCreateFlow(tag),
		isUplink: isUplink,
		nowFn:    reg.nowFn,
	}
}

func (r *RateReader) throttle(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := mb.Len(); n > 0 {
		now := r.nowFn()
		rate := r.user.effectiveRate(now)
		if rate > 0 {
			if werr := r.user.bucket.WaitN(r.ctx, int(n)); werr != nil {
				buf.ReleaseMulti(mb)
				return nil, werr
			}
			now = r.nowFn()
		}
		if r.isUplink {
			r.flow.recordUp(int64(n), now)
		} else {
			r.flow.recordDown(int64(n), now)
		}
	}
	return mb, err
}

// ReadMultiBuffer implements buf.Reader.
func (r *RateReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.inner.ReadMultiBuffer()
	return r.throttle(mb, err)
}

// ReadMultiBufferTimeout implements buf.TimeoutReader.
func (r *RateReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	if tr, ok := r.inner.(buf.TimeoutReader); ok {
		mb, err := tr.ReadMultiBufferTimeout(d)
		return r.throttle(mb, err)
	}
	mb, err := r.inner.ReadMultiBuffer()
	return r.throttle(mb, err)
}

// Interrupt forwards interruption to the underlying reader if supported.
func (r *RateReader) Interrupt() {
	common.Interrupt(r.inner)
}

// RateConn wraps a net.Conn with dynamic token-bucket throttling for VisionLimiterHook.
// Because VisionLimiterHook only wraps the client-facing inbound conn, Read maps to
// uplink and Write maps to downlink.
type RateConn struct {
	net.Conn
	user   *userState
	flow   *inboundFlow
	nowFn  func() time.Time
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

// NewRateConn returns a throttled net.Conn bound to user's dynamic TokenBucket.
func NewRateConn(conn net.Conn, user *userState, nowFn func() time.Time) *RateConn {
	return NewRateConnForInbound(conn, user, "", nowFn)
}

// NewRateConnForInbound returns a throttled net.Conn bound to user's shared TokenBucket
// while attributing traffic bytes and peaks to inboundTag.
func NewRateConnForInbound(conn net.Conn, user *userState, inboundTag string, nowFn func() time.Time) *RateConn {
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &RateConn{
		Conn:   conn,
		user:   user,
		flow:   user.getOrCreateFlow(strings.TrimSpace(inboundTag)),
		nowFn:  nowFn,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Read reads from the underlying conn and throttles/accounts uplink bytes.
func (c *RateConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		now := c.nowFn()
		if c.user.effectiveRate(now) > 0 {
			if werr := c.user.bucket.WaitN(c.ctx, n); werr != nil {
				if err != nil {
					return n, err
				}
				return n, werr
			}
			now = c.nowFn()
		}
		c.flow.recordUp(int64(n), now)
	}
	return n, err
}

// Write paces outgoing bytes in burst-sized chunks and accounts downlink bytes.
func (c *RateConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Write(p)
	}
	total := 0
	for len(p) > 0 {
		now := c.nowFn()
		rate := c.user.effectiveRate(now)
		chunk := len(p)
		if rate > 0 {
			if maxChunk := c.user.bucket.MaxChunk(); maxChunk > 0 && chunk > maxChunk {
				chunk = maxChunk
			}
			if err := c.user.bucket.WaitN(c.ctx, chunk); err != nil {
				return total, err
			}
			now = c.nowFn()
		}
		n, err := c.Conn.Write(p[:chunk])
		if n > 0 {
			total += n
			c.flow.recordDown(int64(n), now)
		}
		if err != nil {
			return total, err
		}
		p = p[chunk:]
	}
	return total, nil
}

// Close cancels pending token waits and closes the underlying connection.
func (c *RateConn) Close() error {
	var err error
	c.once.Do(func() {
		c.cancel()
		err = c.Conn.Close()
	})
	return err
}

// CloseWrite preserves TCP half-close when supported by the underlying connection.
func (c *RateConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
