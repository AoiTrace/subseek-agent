package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/forward"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

type clientStream struct {
	id     uint32
	dataCh chan []byte
	done   chan struct{}
	once   sync.Once
}

func newClientStream(id uint32) *clientStream {
	return &clientStream{
		id:     id,
		dataCh: make(chan []byte, streamQueueCap),
		done:   make(chan struct{}),
	}
}

func (st *clientStream) close() {
	st.once.Do(func() { close(st.done) })
}

type clientStreamPipeReader struct {
	st  *clientStream
	rem []byte
}

func (r *clientStreamPipeReader) Read(p []byte) (int, error) {
	if len(r.rem) > 0 {
		n := copy(p, r.rem)
		r.rem = r.rem[n:]
		return n, nil
	}
	select {
	case data := <-r.st.dataCh:
		n := copy(p, data)
		if n < len(data) {
			r.rem = data[n:]
		}
		return n, nil
	case <-r.st.done:
		return 0, io.EOF
	}
}

type clientStreamPipeWriter struct {
	mux *muxConn
	id  uint32
}

func (w *clientStreamPipeWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > 32*1024 {
			chunkLen = 32 * 1024
		}
		chunk := make([]byte, chunkLen)
		copy(chunk, p[:chunkLen])
		if err := w.mux.writeFrame(frameData, w.id, chunk); err != nil {
			return total, err
		}
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

// TunnelClient actively dials an entry TunnelServer to establish a persistent
// reverse tunnel (designed for 128MB lite_landing nodes).
type TunnelClient struct {
	spec           protocol.TunnelClientSpec
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	connected      atomic.Bool
	firstConnectCh chan struct{}
	firstOnce      sync.Once
	onUDPClientIP  func(netip.AddrPort)
}

// StartTunnelClient launches a reconnecting reverse tunnel client.
func StartTunnelClient(parentCtx context.Context, spec protocol.TunnelClientSpec) (*TunnelClient, error) {
	if spec.TunnelID == "" {
		return nil, errors.New("tunnel_id is required")
	}
	if spec.EntryAddr == "" || spec.Token == "" {
		return nil, fmt.Errorf("tunnel %s: entry_addr and token are required", spec.TunnelID)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	tc := &TunnelClient{
		spec:           spec,
		ctx:            ctx,
		cancel:         cancel,
		firstConnectCh: make(chan struct{}),
	}
	tc.wg.Add(1)
	go tc.loop()
	return tc, nil
}

// Connected reports whether the client currently holds an authenticated session.
func (tc *TunnelClient) Connected() bool {
	return tc.connected.Load()
}

// WaitFirstConnect waits up to timeout for the first successful handshake.
func (tc *TunnelClient) WaitFirstConnect(timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-tc.firstConnectCh:
		return true
	case <-tc.ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

// Close stops the client and waits for all background goroutines to exit.
func (tc *TunnelClient) Close() {
	tc.cancel()
	tc.wg.Wait()
}

func (tc *TunnelClient) loop() {
	defer tc.wg.Done()
	delays := []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}
	attempt := 0
	for {
		if tc.ctx.Err() != nil {
			return
		}
		err := tc.runSession()
		tc.connected.Store(false)
		if tc.ctx.Err() != nil {
			return
		}
		if err == nil {
			attempt = 0
		}
		d := delays[attempt]
		if attempt < len(delays)-1 {
			attempt++
		}
		timer := time.NewTimer(d)
		select {
		case <-tc.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (tc *TunnelClient) runSession() error {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(tc.ctx, "tcp", tc.spec.EntryAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	mux := newMuxConn(conn)
	if err := mux.writeFrame(frameAuth, 0, encodeAuthPayload(tc.spec.TunnelID, tc.spec.Token)); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(authTimeout))
	resp, err := readFrame(conn)
	if err != nil {
		return err
	}
	if resp.ftype != frameAuthOK {
		return fmt.Errorf("tunnel auth rejected: %s", string(resp.payload))
	}

	tc.connected.Store(true)
	tc.firstOnce.Do(func() { close(tc.firstConnectCh) })

	sessCtx, sessCancel := context.WithCancel(tc.ctx)
	var sessWG sync.WaitGroup
	var stMu sync.Mutex
	streams := make(map[uint32]*clientStream)
	removeStream := func(id uint32) {
		stMu.Lock()
		if st, ok := streams[id]; ok {
			st.close()
			delete(streams, id)
		}
		stMu.Unlock()
	}
	defer func() {
		sessCancel()
		_ = conn.Close()
		stMu.Lock()
		for id, st := range streams {
			st.close()
			delete(streams, id)
		}
		stMu.Unlock()
		sessWG.Wait()
	}()

	stopWatch := context.AfterFunc(sessCtx, func() { _ = conn.Close() })
	defer stopWatch()

	// Keepalive ping loop.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if err := mux.writeFrame(framePing, 0, nil); err != nil {
					sessCancel()
					return
				}
			}
		}
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(sessionReadTimout))
		f, rerr := readFrame(conn)
		if rerr != nil {
			return rerr
		}
		switch f.ftype {
		case framePing:
			if err := mux.writeFrame(framePong, 0, nil); err != nil {
				return err
			}
		case framePong:
		case frameOpen:
			proto, target, derr := decodeOpenPayload(f.payload)
			if derr != nil {
				_ = mux.writeFrame(frameOpenErr, f.streamID, []byte(derr.Error()))
				continue
			}
			if !tc.isPermitted(proto, target) {
				_ = mux.writeFrame(frameOpenErr, f.streamID, []byte("target not permitted"))
				continue
			}
			st := newClientStream(f.streamID)
			stMu.Lock()
			streams[f.streamID] = st
			stMu.Unlock()

			sessWG.Add(1)
			go func() {
				defer sessWG.Done()
				defer removeStream(st.id)
				if proto == protoTCP {
					tc.handleTCPStream(sessCtx, mux, st, target)
				} else {
					tc.handleUDPStream(sessCtx, mux, st, target)
				}
			}()
		case frameData:
			stMu.Lock()
			st := streams[f.streamID]
			stMu.Unlock()
			if st == nil {
				continue
			}
			select {
			case st.dataCh <- f.payload:
			case <-st.done:
			case <-sessCtx.Done():
			}
		case frameClose:
			removeStream(f.streamID)
		}
	}
}

func (tc *TunnelClient) isPermitted(proto uint8, target string) bool {
	if tc.spec.EnableSOCKS5Exit && proto == protoTCP {
		if strings.EqualFold(target, "socks5") {
			return true
		}
		if tc.spec.LocalSOCKS5Addr != "" && strings.EqualFold(target, tc.spec.LocalSOCKS5Addr) {
			return true
		}
	}
	return isTargetAllowed(target, tc.spec.AllowedTargets)
}

func (tc *TunnelClient) handleTCPStream(ctx context.Context, mux *muxConn, st *clientStream, target string) {
	// Built-in lightweight SOCKS5 exit when requested without external local SOCKS5 address.
	if tc.spec.EnableSOCKS5Exit && strings.EqualFold(target, "socks5") && tc.spec.LocalSOCKS5Addr == "" {
		if err := mux.writeFrame(frameOpenOK, st.id, nil); err != nil {
			return
		}
		_ = serveSOCKS5Stream(ctx, &clientStreamPipeReader{st: st}, &clientStreamPipeWriter{mux: mux, id: st.id}, tc.spec.AllowedTargets)
		_ = mux.writeFrame(frameClose, st.id, nil)
		return
	}
	if tc.spec.EnableSOCKS5Exit && strings.EqualFold(target, "socks5") && tc.spec.LocalSOCKS5Addr != "" {
		target = tc.spec.LocalSOCKS5Addr
	}

	dialer := net.Dialer{Timeout: 10 * time.Second}
	up, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		_ = mux.writeFrame(frameOpenErr, st.id, []byte(err.Error()))
		return
	}
	defer up.Close()

	if err := mux.writeFrame(frameOpenOK, st.id, nil); err != nil {
		return
	}
	stopWatch := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-st.done:
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				return
			case <-ctx.Done():
				return
			case data := <-st.dataCh:
				if _, werr := up.Write(data); werr != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := up.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if werr := mux.writeFrame(frameData, st.id, chunk); werr != nil {
					return
				}
			}
			if rerr != nil {
				_ = mux.writeFrame(frameClose, st.id, nil)
				return
			}
		}
	}()
	wg.Wait()
}

func (tc *TunnelClient) handleUDPStream(ctx context.Context, mux *muxConn, st *clientStream, target string) {
	ua, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		_ = mux.writeFrame(frameOpenErr, st.id, []byte(err.Error()))
		return
	}
	up, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		_ = mux.writeFrame(frameOpenErr, st.id, []byte(err.Error()))
		return
	}
	defer up.Close()

	if err := mux.writeFrame(frameOpenOK, st.id, nil); err != nil {
		return
	}
	stopWatch := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-st.done:
				_ = up.Close()
				return
			case <-ctx.Done():
				_ = up.Close()
				return
			case data := <-st.dataCh:
				payload := data
				if ap, unwrapped, hasUOA, uerr := forward.UnwrapUOA(data); uerr != nil {
					continue
				} else if hasUOA {
					if tc.onUDPClientIP != nil {
						tc.onUDPClientIP(ap)
					}
					payload = unwrapped
				}
				if _, werr := up.Write(payload); werr != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, rerr := up.Read(buf)
			if rerr != nil {
				_ = mux.writeFrame(frameClose, st.id, nil)
				return
			}
			if n == 0 {
				continue
			}
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if werr := mux.writeFrame(frameData, st.id, chunk); werr != nil {
				return
			}
		}
	}()
	wg.Wait()
}
