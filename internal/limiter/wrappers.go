package limiter

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

// RateWriter implements xray common/buf.Writer with dynamic token-bucket throttling
// and byte/peak accounting. It preserves ownership semantics of buf.MultiBuffer.
type RateWriter struct {
	ctx      context.Context
	inner    buf.Writer
	user     *userState
	isUplink bool
	nowFn    func() time.Time
}

// NewRateWriter wraps an xray buf.Writer for the given user email and direction.
func NewRateWriter(ctx context.Context, inner buf.Writer, reg *Registry, email string, isUplink bool) *RateWriter {
	if ctx == nil {
		ctx = context.Background()
	}
	return &RateWriter{
		ctx:      ctx,
		inner:    inner,
		user:     reg.getOrCreateUser(email),
		isUplink: isUplink,
		nowFn:    reg.nowFn,
	}
}

// WriteMultiBuffer throttles mb according to the user's live TokenBucket (or passes
// straight through when unlimited) and delegates to the underlying Writer.
func (w *RateWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	size := mb.Len()
	if size > 0 {
		w.user.effectiveRate(w.nowFn())
		if err := w.user.bucket.WaitN(w.ctx, int(size)); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
		if w.isUplink {
			w.user.recordUp(int64(size), w.nowFn())
		} else {
			w.user.recordDown(int64(size), w.nowFn())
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

// RateReader implements xray common/buf.Reader and buf.TimeoutReader with dynamic
// token-bucket throttling and byte/peak accounting.
type RateReader struct {
	ctx      context.Context
	inner    buf.Reader
	user     *userState
	isUplink bool
	nowFn    func() time.Time
}

// NewRateReader wraps an xray buf.Reader for the given user email and direction.
func NewRateReader(ctx context.Context, inner buf.Reader, reg *Registry, email string, isUplink bool) *RateReader {
	if ctx == nil {
		ctx = context.Background()
	}
	return &RateReader{
		ctx:      ctx,
		inner:    inner,
		user:     reg.getOrCreateUser(email),
		isUplink: isUplink,
		nowFn:    reg.nowFn,
	}
}

func (r *RateReader) throttle(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := mb.Len(); n > 0 {
		r.user.effectiveRate(r.nowFn())
		if werr := r.user.bucket.WaitN(r.ctx, int(n)); werr != nil {
			buf.ReleaseMulti(mb)
			return nil, werr
		}
		if r.isUplink {
			r.user.recordUp(int64(n), r.nowFn())
		} else {
			r.user.recordDown(int64(n), r.nowFn())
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
	nowFn  func() time.Time
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

// NewRateConn returns a throttled net.Conn bound to user's dynamic TokenBucket.
func NewRateConn(conn net.Conn, user *userState, nowFn func() time.Time) *RateConn {
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &RateConn{
		Conn:   conn,
		user:   user,
		nowFn:  nowFn,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Read reads from the underlying conn and throttles/accounts uplink bytes.
func (c *RateConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.user.effectiveRate(c.nowFn())
		if werr := c.user.bucket.WaitN(c.ctx, n); werr != nil {
			if err != nil {
				return n, err
			}
			return n, werr
		}
		c.user.recordUp(int64(n), c.nowFn())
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
		c.user.effectiveRate(c.nowFn())
		maxChunk := c.user.bucket.MaxChunk()
		chunk := len(p)
		if maxChunk > 0 && chunk > maxChunk {
			chunk = maxChunk
		}
		if err := c.user.bucket.WaitN(c.ctx, chunk); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(p[:chunk])
		if n > 0 {
			total += n
			c.user.recordDown(int64(n), c.nowFn())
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
