package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/forward"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

type serverStream struct {
	id     uint32
	openCh chan error
	dataCh chan []byte
	done   chan struct{}
	once   sync.Once
}

func newServerStream(id uint32) *serverStream {
	return &serverStream{
		id:     id,
		openCh: make(chan error, 1),
		dataCh: make(chan []byte, streamQueueCap),
		done:   make(chan struct{}),
	}
}

func (st *serverStream) close() {
	st.once.Do(func() {
		close(st.done)
	})
}

type serverSession struct {
	mux     *muxConn
	done    chan struct{}
	once    sync.Once
	nextID  atomic.Uint32
	mu      sync.Mutex
	streams map[uint32]*serverStream
}

func newServerSession(c net.Conn) *serverSession {
	return &serverSession{
		mux:     newMuxConn(c),
		done:    make(chan struct{}),
		streams: make(map[uint32]*serverStream),
	}
}

func (s *serverSession) close() {
	s.once.Do(func() {
		close(s.done)
		_ = s.mux.conn.Close()
		s.mu.Lock()
		for id, st := range s.streams {
			st.close()
			delete(s.streams, id)
		}
		s.mu.Unlock()
	})
}

func (s *serverSession) openStream(ctx context.Context, proto uint8, target string) (*serverStream, error) {
	id := s.nextID.Add(1)
	st := newServerStream(id)
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return nil, errors.New("tunnel session closed")
	default:
		s.streams[id] = st
	}
	s.mu.Unlock()

	if err := s.mux.writeFrame(frameOpen, id, encodeOpenPayload(proto, target)); err != nil {
		s.removeStream(id)
		return nil, err
	}

	timer := time.NewTimer(openTimeout)
	defer timer.Stop()
	select {
	case err := <-st.openCh:
		if err != nil {
			s.removeStream(id)
			return nil, err
		}
		return st, nil
	case <-s.done:
		s.removeStream(id)
		return nil, errors.New("tunnel session closed during open")
	case <-ctx.Done():
		_ = s.mux.writeFrame(frameClose, id, nil)
		s.removeStream(id)
		return nil, ctx.Err()
	case <-timer.C:
		_ = s.mux.writeFrame(frameClose, id, nil)
		s.removeStream(id)
		return nil, errors.New("timeout waiting for tunnel stream open")
	}
}

func (s *serverSession) removeStream(id uint32) {
	s.mu.Lock()
	if st, ok := s.streams[id]; ok {
		st.close()
		delete(s.streams, id)
	}
	s.mu.Unlock()
}

// TunnelServer listens for authenticated reverse tunnel connections from TunnelClient
// and forwards configured local/public bind_forwards ports into the tunnel.
type TunnelServer struct {
	spec       protocol.TunnelServerSpec
	ctx        context.Context
	cancel     context.CancelFunc
	ln         net.Listener
	bindLns    []net.Listener
	bindUDPs   []*net.UDPConn
	wg         sync.WaitGroup
	activeSess atomic.Pointer[serverSession]
}

// StartTunnelServer validates spec, binds the control listener and bind_forwards,
// and starts serving until Close is called.
func StartTunnelServer(parentCtx context.Context, spec protocol.TunnelServerSpec) (*TunnelServer, error) {
	if spec.TunnelID == "" {
		return nil, errors.New("tunnel_id is required")
	}
	if spec.ListenAddr == "" {
		return nil, fmt.Errorf("tunnel %s: listen_addr is required", spec.TunnelID)
	}
	if len(spec.TokenHash) != 64 {
		return nil, fmt.Errorf("tunnel %s: token_hash must be 64-char sha256 hex", spec.TunnelID)
	}

	ln, err := net.Listen("tcp", spec.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("tunnel %s listen %s: %w", spec.TunnelID, spec.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	ts := &TunnelServer{
		spec:   spec,
		ctx:    ctx,
		cancel: cancel,
		ln:     ln,
	}

	ts.wg.Add(1)
	go ts.acceptLoop()

	for _, bf := range spec.BindForwards {
		if bf.ListenPort < 1 || bf.ListenPort > 65535 || bf.RemoteTarget == "" {
			ts.Close()
			return nil, fmt.Errorf("tunnel %s: invalid bind_forward %q", spec.TunnelID, bf.ID)
		}
		lhost := bf.ListenAddr
		if lhost == "" {
			lhost = "127.0.0.1"
		}
		addr := net.JoinHostPort(lhost, strconv.Itoa(bf.ListenPort))
		for _, p := range expandTunnelProtos(bf.Protocol) {
			if p == "tcp" {
				bln, berr := net.Listen("tcp", addr)
				if berr != nil {
					ts.Close()
					return nil, fmt.Errorf("tunnel %s bind tcp %s: %w", spec.TunnelID, addr, berr)
				}
				ts.bindLns = append(ts.bindLns, bln)
				ts.wg.Add(1)
				go ts.serveBindTCP(bln, bf)
			} else {
				ua, rerr := net.ResolveUDPAddr("udp", addr)
				if rerr != nil {
					ts.Close()
					return nil, rerr
				}
				upc, uerr := net.ListenUDP("udp", ua)
				if uerr != nil {
					ts.Close()
					return nil, fmt.Errorf("tunnel %s bind udp %s: %w", spec.TunnelID, addr, uerr)
				}
				ts.bindUDPs = append(ts.bindUDPs, upc)
				ts.wg.Add(1)
				go ts.serveBindUDP(upc, bf)
			}
		}
	}
	return ts, nil
}

// ListenAddr returns the bound control address (useful when ListenAddr used port 0).
func (ts *TunnelServer) ListenAddr() string {
	return ts.ln.Addr().String()
}

// HasActiveSession reports whether a client is currently connected and authenticated.
func (ts *TunnelServer) HasActiveSession() bool {
	return ts.activeSess.Load() != nil
}

// Close tears down the control listener, active session, bind listeners, and waits for all goroutines.
func (ts *TunnelServer) Close() {
	ts.cancel()
	_ = ts.ln.Close()
	for _, bln := range ts.bindLns {
		_ = bln.Close()
	}
	for _, upc := range ts.bindUDPs {
		_ = upc.Close()
	}
	if old := ts.activeSess.Swap(nil); old != nil {
		old.close()
	}
	ts.wg.Wait()
}

func (ts *TunnelServer) acceptLoop() {
	defer ts.wg.Done()
	for {
		conn, err := ts.ln.Accept()
		if err != nil {
			return
		}
		ts.wg.Add(1)
		go func(c net.Conn) {
			defer ts.wg.Done()
			ts.handleControlConn(c)
		}(conn)
	}
}

func (ts *TunnelServer) handleControlConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(authTimeout))
	f, err := readFrame(conn)
	if err != nil || f.ftype != frameAuth {
		return
	}
	tid, tok, err := decodeAuthPayload(f.payload)
	if err != nil || tid != ts.spec.TunnelID || !verifyTokenHash(tok, ts.spec.TokenHash) {
		_ = newMuxConn(conn).writeFrame(frameAuthErr, 0, []byte("unauthorized"))
		return
	}

	sess := newServerSession(conn)
	// Publish the active session before replying with frameAuthOK so clients
	// dialing bind_forwards immediately after handshake never observe a nil session.
	prev := ts.activeSess.Swap(sess)
	defer func() {
		ts.activeSess.CompareAndSwap(sess, nil)
		sess.close()
	}()
	if err := sess.mux.writeFrame(frameAuthOK, 0, nil); err != nil {
		if prev != nil {
			ts.activeSess.CompareAndSwap(sess, prev)
		}
		return
	}
	if prev != nil {
		prev.close()
	}

	stopWatch := context.AfterFunc(ts.ctx, func() { sess.close() })
	defer stopWatch()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(sessionReadTimout))
		frame, rerr := readFrame(conn)
		if rerr != nil {
			return
		}
		switch frame.ftype {
		case framePing:
			if werr := sess.mux.writeFrame(framePong, 0, nil); werr != nil {
				return
			}
		case frameOpenOK:
			sess.mu.Lock()
			st := sess.streams[frame.streamID]
			sess.mu.Unlock()
			if st != nil {
				select {
				case st.openCh <- nil:
				default:
				}
			}
		case frameOpenErr:
			sess.mu.Lock()
			st := sess.streams[frame.streamID]
			sess.mu.Unlock()
			if st != nil {
				msg := string(frame.payload)
				if msg == "" {
					msg = "remote refused stream"
				}
				select {
				case st.openCh <- errors.New(msg):
				default:
				}
			}
		case frameData:
			sess.mu.Lock()
			st := sess.streams[frame.streamID]
			sess.mu.Unlock()
			if st == nil {
				continue
			}
			select {
			case st.dataCh <- frame.payload:
			case <-st.done:
			case <-sess.done:
			}
		case frameClose:
			sess.removeStream(frame.streamID)
		}
	}
}

func (ts *TunnelServer) serveBindTCP(ln net.Listener, bf protocol.TunnelBindForward) {
	defer ts.wg.Done()
	var connWG sync.WaitGroup
	defer connWG.Wait()
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		sess := ts.activeSess.Load()
		if sess == nil {
			_ = client.Close()
			continue
		}
		connWG.Add(1)
		go func(c net.Conn, s *serverSession) {
			defer connWG.Done()
			defer c.Close()
			st, oerr := s.openStream(ts.ctx, protoTCP, bf.RemoteTarget)
			if oerr != nil {
				return
			}
			defer func() {
				_ = s.mux.writeFrame(frameClose, st.id, nil)
				s.removeStream(st.id)
			}()

			stopWatch := context.AfterFunc(ts.ctx, func() { _ = c.Close() })
			defer stopWatch()
			watchDone := make(chan struct{})
			defer close(watchDone)
			go func() {
				select {
				case <-st.done:
					_ = c.Close()
				case <-watchDone:
				}
			}()

			var pumpWG sync.WaitGroup
			pumpWG.Add(2)
			go func() {
				defer pumpWG.Done()
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						chunk := make([]byte, n)
						copy(chunk, buf[:n])
						if werr := s.mux.writeFrame(frameData, st.id, chunk); werr != nil {
							return
						}
					}
					if rerr != nil {
						if errors.Is(rerr, io.EOF) {
							_ = s.mux.writeFrame(frameClose, st.id, nil)
						}
						return
					}
				}
			}()
			go func() {
				defer pumpWG.Done()
				for {
					select {
					case <-st.done:
						return
					case <-s.done:
						return
					case data := <-st.dataCh:
						if _, werr := c.Write(data); werr != nil {
							return
						}
					}
				}
			}()
			pumpWG.Wait()
		}(client, sess)
	}
}

type tunnelUDPSess struct {
	sess     *serverSession
	stream   *serverStream
	lastSeen atomic.Int64
}

func (ts *TunnelServer) serveBindUDP(pc *net.UDPConn, bf protocol.TunnelBindForward) {
	defer ts.wg.Done()
	var mu sync.Mutex
	var sessWG sync.WaitGroup
	sessions := make(map[string]*tunnelUDPSess)
	reapDone := make(chan struct{})
	defer func() {
		close(reapDone)
		mu.Lock()
		for k, us := range sessions {
			_ = us.sess.mux.writeFrame(frameClose, us.stream.id, nil)
			us.sess.removeStream(us.stream.id)
			delete(sessions, k)
		}
		mu.Unlock()
		sessWG.Wait()
	}()

	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-reapDone:
				return
			case <-ts.ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-60 * time.Second).UnixNano()
				mu.Lock()
				for k, us := range sessions {
					if us.lastSeen.Load() < cutoff {
						_ = us.sess.mux.writeFrame(frameClose, us.stream.id, nil)
						us.sess.removeStream(us.stream.id)
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, 64*1024)
	for {
		n, cAddr, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		sess := ts.activeSess.Load()
		if sess == nil {
			continue
		}
		key := cAddr.String()
		mu.Lock()
		us, ok := sessions[key]
		if ok && us.sess != sess {
			us.sess.removeStream(us.stream.id)
			delete(sessions, key)
			ok = false
		}
		mu.Unlock()

		if !ok {
			st, oerr := sess.openStream(ts.ctx, protoUDP, bf.RemoteTarget)
			if oerr != nil {
				continue
			}
			us = &tunnelUDPSess{sess: sess, stream: st}
			us.lastSeen.Store(time.Now().UnixNano())
			mu.Lock()
			sessions[key] = us
			mu.Unlock()

			sessWG.Add(1)
			go func(addr *net.UDPAddr, k string, u *tunnelUDPSess) {
				defer sessWG.Done()
				defer func() {
					mu.Lock()
					if cur := sessions[k]; cur == u {
						delete(sessions, k)
					}
					mu.Unlock()
					u.sess.removeStream(u.stream.id)
				}()
				for {
					select {
					case <-u.stream.done:
						return
					case <-u.sess.done:
						return
					case data := <-u.stream.dataCh:
						u.lastSeen.Store(time.Now().UnixNano())
						payload := data
						if _, unwrapped, hasUOA, uerr := forward.UnwrapUOA(data); uerr == nil && hasUOA {
							payload = unwrapped
						}
						if _, werr := pc.WriteToUDP(payload, addr); werr != nil {
							return
						}
					}
				}
			}(cAddr, key, us)
		}

		us.lastSeen.Store(time.Now().UnixNano())
		var payload []byte
		if bf.UOAEnabled {
			wrapped, werr := forward.WrapUOA(cAddr.AddrPort(), buf[:n])
			if werr != nil {
				continue
			}
			payload = wrapped
		} else {
			payload = make([]byte, n)
			copy(payload, buf[:n])
		}
		if werr := us.sess.mux.writeFrame(frameData, us.stream.id, payload); werr != nil {
			us.sess.removeStream(us.stream.id)
		}
	}
}
