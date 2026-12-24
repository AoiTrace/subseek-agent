package linktest

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	EngineIperf3     = "iperf3"
	EngineBuiltinTCP = "builtin-tcp"

	defaultServerTTLSec = 30
	maxServerTTLSec     = 300
	defaultDurationSec  = 5
	maxDurationSec      = 30
	defaultStreams      = 1
	maxStreams          = 16
	builtinChunkSize    = 64 * 1024
)

var safeDomainRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)

func normalizeSafeTargetHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" || strings.HasPrefix(host, "-") {
		return "", fmt.Errorf("invalid target_host %q", raw)
	}
	bracketed := false
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return "", fmt.Errorf("invalid target_host %q", raw)
		}
		host = host[1 : len(host)-1]
		bracketed = true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if bracketed || !safeDomainRe.MatchString(host) {
		return "", fmt.Errorf("invalid target_host %q", raw)
	}
	return host, nil
}

type tempSpeedServer struct {
	port      int
	tokenHash [sha256.Size]byte
	tokenUsed atomic.Bool
	cancel    context.CancelFunc
	ln        net.Listener
	cmd       *exec.Cmd
	wg        sync.WaitGroup
	mu        sync.Mutex
	sessions  map[string]*builtinSession
}

type builtinSession struct {
	id          string
	reverse     bool
	duration    time.Duration
	maxStreams  int
	curStreams  atomic.Int32
	bytes       atomic.Int64
	startedAt   time.Time
	doneCh      chan struct{}
	once        sync.Once
	mu          sync.Mutex
	streamWG    sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
}

func (ts *tempSpeedServer) stop() {
	ts.cancel()
	if ts.ln != nil {
		_ = ts.ln.Close()
	}
	ts.wg.Wait()
}

// Service manages ephemeral iperf3 / builtin-tcp speedtest servers and client runs.
// When idle, zero background goroutines run.
type Service struct {
	mu           sync.Mutex
	servers      map[int]*tempSpeedServer
	LookPath     func(string) (string, error)
	RunIperf     func(ctx context.Context, bin string, args []string) ([]byte, error)
	ForceBuiltin bool
}

// NewService creates an idle linktest Service.
func NewService() *Service {
	return &Service{
		servers:  make(map[int]*tempSpeedServer),
		LookPath: exec.LookPath,
	}
}

// Close destroys all active ephemeral speedtest servers and waits for complete cleanup.
func (s *Service) Close() error {
	s.mu.Lock()
	list := make([]*tempSpeedServer, 0, len(s.servers))
	for port, ts := range s.servers {
		list = append(list, ts)
		delete(s.servers, port)
	}
	s.mu.Unlock()
	for _, ts := range list {
		ts.stop()
	}
	return nil
}

// ActiveServers returns the count of currently running ephemeral servers.
func (s *Service) ActiveServers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.servers)
}

func (s *Service) findIperf3() (string, bool) {
	if s.ForceBuiltin {
		return "", false
	}
	lp := s.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	path, err := lp("iperf3")
	if err != nil || path == "" {
		return "", false
	}
	return path, true
}

// Handle executes a forward.iperf3 command ("start_server" or "run_client").
func (s *Service) Handle(ctx context.Context, req protocol.ForwardIperf3Payload) protocol.ForwardIperf3ResultPayload {
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "start_server":
		return s.startServer(ctx, req)
	case "run_client":
		return s.runClient(ctx, req)
	default:
		return protocol.ForwardIperf3ResultPayload{
			TaskID: req.TaskID,
			OK:     false,
			Error:  fmt.Sprintf("unsupported iperf3 action %q", req.Action),
		}
	}
}

func (s *Service) startServer(parentCtx context.Context, req protocol.ForwardIperf3Payload) protocol.ForwardIperf3ResultPayload {
	if req.ListenPort < 0 || req.ListenPort > 65535 {
		return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: "invalid listen_port"}
	}
	ttlSec := req.TTLSec
	if ttlSec <= 0 {
		ttlSec = defaultServerTTLSec
	}
	if ttlSec > maxServerTTLSec {
		ttlSec = maxServerTTLSec
	}
	ttlCtx, cancel := context.WithTimeout(parentCtx, time.Duration(ttlSec)*time.Second)

	// Upstream iperf3 CLI has no token auth flag; whenever a token is requested
	// or iperf3 is absent, use the authenticated builtin-tcp engine so tokens
	// are cryptographically enforced and ephemeral ports are always exact.
	if req.Token == "" {
		if bin, ok := s.findIperf3(); ok {
			port := req.ListenPort
			if port == 0 {
				var err error
				port, err = pickFreeTCPPort()
				if err != nil {
					cancel()
					return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: err.Error()}
				}
			}
			args := []string{"-s", "-1", "-p", strconv.Itoa(port)}
			cmd := exec.CommandContext(ttlCtx, bin, args...)
			if err := cmd.Start(); err != nil {
				cancel()
				return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: err.Error()}
			}
			ts := &tempSpeedServer{port: port, cancel: cancel, cmd: cmd}
			s.registerServer(ts)
			ts.wg.Add(1)
			go func() {
				defer ts.wg.Done()
				_ = cmd.Wait()
				s.unregisterServer(port, ts)
				cancel()
			}()
			return protocol.ForwardIperf3ResultPayload{
				TaskID:     req.TaskID,
				OK:         true,
				ListenPort: port,
				Engine:     EngineIperf3,
			}
		}
	}

	ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(req.ListenPort)))
	if err != nil {
		cancel()
		return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: err.Error()}
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ts := &tempSpeedServer{
		port:      port,
		tokenHash: sha256.Sum256([]byte(req.Token)),
		cancel:    cancel,
		ln:        ln,
		sessions:  make(map[string]*builtinSession),
	}
	s.registerServer(ts)

	ts.wg.Add(1)
	go func() {
		defer ts.wg.Done()
		defer s.unregisterServer(port, ts)
		defer cancel()

		stopWatch := context.AfterFunc(ttlCtx, func() { _ = ln.Close() })
		defer stopWatch()

		var connWG sync.WaitGroup
		defer connWG.Wait()

		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			connWG.Add(1)
			go func(c net.Conn) {
				defer connWG.Done()
				ts.handleBuiltinConn(ttlCtx, c)
			}(conn)
		}
	}()

	return protocol.ForwardIperf3ResultPayload{
		TaskID:     req.TaskID,
		OK:         true,
		ListenPort: port,
		Engine:     EngineBuiltinTCP,
	}
}

func (s *Service) registerServer(ts *tempSpeedServer) {
	s.mu.Lock()
	if old := s.servers[ts.port]; old != nil {
		go old.stop()
	}
	s.servers[ts.port] = ts
	s.mu.Unlock()
}

func (s *Service) unregisterServer(port int, ts *tempSpeedServer) {
	s.mu.Lock()
	if cur := s.servers[port]; cur == ts {
		delete(s.servers, port)
	}
	s.mu.Unlock()
}

type builtinControlReq struct {
	Token       string `json:"token"`
	Streams     int    `json:"streams"`
	DurationSec int    `json:"duration_sec"`
	Reverse     bool   `json:"reverse"`
}

type builtinControlResp struct {
	OK         bool   `json:"ok"`
	SessionID  string `json:"session_id,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (ts *tempSpeedServer) handleBuiltinConn(ttlCtx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 4096)
	magic, err := br.ReadString('\n')
	if err != nil {
		return
	}
	magic = strings.TrimSpace(magic)
	switch magic {
	case "SSTEST1":
		ts.handleControlConn(ttlCtx, conn, br)
	case "SSDATA1":
		ts.handleDataConn(ttlCtx, conn, br)
	}
}

func (ts *tempSpeedServer) handleControlConn(ttlCtx context.Context, conn net.Conn, br *bufio.Reader) {
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req builtinControlReq
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeJSONLine(conn, builtinControlResp{OK: false, Error: "invalid control request"})
		return
	}
	gotHash := sha256.Sum256([]byte(req.Token))
	if subtle.ConstantTimeCompare(gotHash[:], ts.tokenHash[:]) != 1 {
		_ = writeJSONLine(conn, builtinControlResp{OK: false, Error: "unauthorized"})
		return
	}
	if !ts.tokenUsed.CompareAndSwap(false, true) {
		_ = writeJSONLine(conn, builtinControlResp{OK: false, Error: "token already consumed"})
		return
	}

	streams := clampInt(req.Streams, defaultStreams, 1, maxStreams)
	durSec := clampInt(req.DurationSec, defaultDurationSec, 1, maxDurationSec)
	dur := time.Duration(durSec) * time.Second
	sessID := randomHex16()
	sctx, scancel := context.WithTimeout(ttlCtx, dur+5*time.Second)
	sess := &builtinSession{
		id:         sessID,
		reverse:    req.Reverse,
		duration:   dur,
		maxStreams: streams,
		startedAt:  time.Now(),
		doneCh:     make(chan struct{}),
		ctx:        sctx,
		cancel:     scancel,
	}
	ts.mu.Lock()
	ts.sessions[sessID] = sess
	ts.mu.Unlock()
	defer func() {
		scancel()
		ts.mu.Lock()
		delete(ts.sessions, sessID)
		ts.mu.Unlock()
		// One-time test complete; close ephemeral listener promptly.
		ts.cancel()
		if ts.ln != nil {
			_ = ts.ln.Close()
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(dur + 5*time.Second))
	if err := writeJSONLine(conn, builtinControlResp{OK: true, SessionID: sessID}); err != nil {
		return
	}

	// Wait until client closes control conn or session duration + grace elapses.
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		var one [1]byte
		_, _ = br.Read(one[:])
	}()

	timer := time.NewTimer(dur + 3*time.Second)
	defer timer.Stop()
	select {
	case <-waitDone:
	case <-sctx.Done():
	case <-timer.C:
	}
	sess.mu.Lock()
	scancel()
	sess.mu.Unlock()
	sess.streamWG.Wait()
	elapsedMs := time.Since(sess.startedAt).Milliseconds()
	if elapsedMs <= 0 {
		elapsedMs = 1
	}
	_ = writeJSONLine(conn, builtinControlResp{
		OK:         true,
		Bytes:      sess.bytes.Load(),
		DurationMs: elapsedMs,
	})
}

func (ts *tempSpeedServer) handleDataConn(ttlCtx context.Context, conn net.Conn, br *bufio.Reader) {
	sessLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	sessID := strings.TrimSpace(sessLine)
	ts.mu.Lock()
	sess := ts.sessions[sessID]
	ts.mu.Unlock()
	if sess == nil {
		return
	}
	sess.mu.Lock()
	if sess.ctx.Err() != nil {
		sess.mu.Unlock()
		return
	}
	if int(sess.curStreams.Add(1)) > sess.maxStreams {
		sess.mu.Unlock()
		return
	}
	sess.streamWG.Add(1)
	sess.mu.Unlock()
	defer sess.streamWG.Done()

	stopWatch := context.AfterFunc(sess.ctx, func() { _ = conn.Close() })
	defer stopWatch()

	buf := make([]byte, builtinChunkSize)
	if sess.reverse {
		deadline := time.Now().Add(sess.duration)
		_ = conn.SetWriteDeadline(deadline.Add(time.Second))
		for time.Now().Before(deadline) && sess.ctx.Err() == nil && ttlCtx.Err() == nil {
			n, werr := conn.Write(buf)
			if n > 0 {
				sess.bytes.Add(int64(n))
			}
			if werr != nil {
				return
			}
		}
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(sess.duration + 2*time.Second))
	for sess.ctx.Err() == nil && ttlCtx.Err() == nil {
		n, rerr := br.Read(buf)
		if n > 0 {
			sess.bytes.Add(int64(n))
		}
		if rerr != nil {
			return
		}
	}
}

func (s *Service) runClient(ctx context.Context, req protocol.ForwardIperf3Payload) protocol.ForwardIperf3ResultPayload {
	host, herr := normalizeSafeTargetHost(req.TargetHost)
	if herr != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: herr.Error()}
	}
	if req.TargetPort < 1 || req.TargetPort > 65535 {
		return protocol.ForwardIperf3ResultPayload{TaskID: req.TaskID, Error: "invalid target_port"}
	}
	durSec := clampInt(req.DurationSec, defaultDurationSec, 1, maxDurationSec)
	streams := clampInt(req.Streams, defaultStreams, 1, maxStreams)

	if req.Token == "" {
		if bin, ok := s.findIperf3(); ok {
			return s.runExternalIperf3Client(ctx, req.TaskID, bin, host, req.TargetPort, durSec, streams, req.Reverse)
		}
	}
	return runBuiltinClient(ctx, req.TaskID, host, req.TargetPort, durSec, streams, req.Reverse, req.Token)
}

func (s *Service) runExternalIperf3Client(ctx context.Context, taskID, bin, host string, port, durSec, streams int, reverse bool) protocol.ForwardIperf3ResultPayload {
	// Strict argument whitelist; zero shell concatenation.
	args := []string{
		"-J",
		"-c", host,
		"-p", strconv.Itoa(port),
		"-t", strconv.Itoa(durSec),
		"-P", strconv.Itoa(streams),
	}
	if reverse {
		args = append(args, "-R")
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(durSec+15)*time.Second)
	defer cancel()

	var out []byte
	var err error
	if s.RunIperf != nil {
		out, err = s.RunIperf(runCtx, bin, args)
	} else {
		out, err = exec.CommandContext(runCtx, bin, args...).Output()
	}
	if err != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineIperf3, Error: err.Error()}
	}
	return parseIperf3JSON(taskID, out, reverse)
}

func parseIperf3JSON(taskID string, raw []byte, reverse bool) protocol.ForwardIperf3ResultPayload {
	var parsed struct {
		End struct {
			SumSent struct {
				Bytes          int64   `json:"bytes"`
				BitsPerSecond  float64 `json:"bits_per_second"`
				Retransmits    int     `json:"retransmits"`
			} `json:"sum_sent"`
			SumReceived struct {
				Bytes         int64   `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			Streams []struct {
				Sender struct {
					MeanRTT float64 `json:"mean_rtt"`
				} `json:"sender"`
			} `json:"streams"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineIperf3, Error: fmt.Sprintf("parse iperf3 json: %v", err)}
	}
	if parsed.Error != "" {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineIperf3, Error: parsed.Error}
	}
	res := protocol.ForwardIperf3ResultPayload{
		TaskID:      taskID,
		OK:          true,
		Engine:      EngineIperf3,
		Retransmits: parsed.End.SumSent.Retransmits,
	}
	if reverse {
		res.MbpsDown = round2(parsed.End.SumReceived.BitsPerSecond / 1_000_000.0)
		res.Bytes = parsed.End.SumReceived.Bytes
	} else {
		res.MbpsUp = round2(parsed.End.SumSent.BitsPerSecond / 1_000_000.0)
		res.Bytes = parsed.End.SumSent.Bytes
	}
	if len(parsed.End.Streams) > 0 && parsed.End.Streams[0].Sender.MeanRTT > 0 {
		res.RTTMs = round2(parsed.End.Streams[0].Sender.MeanRTT / 1000.0)
	}
	return res
}

func runBuiltinClient(ctx context.Context, taskID, host string, port, durSec, streams int, reverse bool, token string) protocol.ForwardIperf3ResultPayload {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	t0 := time.Now()
	ctrlConn, err := dialer.DialContext(ctx, "tcp", addr)
	rttMs := round2(float64(time.Since(t0).Microseconds()) / 1000.0)
	if err != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineBuiltinTCP, Error: err.Error()}
	}
	defer ctrlConn.Close()

	_ = ctrlConn.SetDeadline(time.Now().Add(time.Duration(durSec+10) * time.Second))
	reqBytes, _ := json.Marshal(builtinControlReq{
		Token:       token,
		Streams:     streams,
		DurationSec: durSec,
		Reverse:     reverse,
	})
	if _, err := ctrlConn.Write(append([]byte("SSTEST1\n"), append(reqBytes, '\n')...)); err != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineBuiltinTCP, Error: err.Error()}
	}

	br := bufio.NewReaderSize(ctrlConn, 4096)
	ackLine, err := br.ReadBytes('\n')
	if err != nil {
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineBuiltinTCP, Error: fmt.Sprintf("read control ack: %v", err)}
	}
	var ack builtinControlResp
	if err := json.Unmarshal(ackLine, &ack); err != nil || !ack.OK || ack.SessionID == "" {
		msg := ack.Error
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if msg == "" {
			msg = "server rejected test session"
		}
		return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineBuiltinTCP, Error: msg}
	}

	dur := time.Duration(durSec) * time.Second
	deadline := time.Now().Add(dur)
	var totalBytes atomic.Int64
	var wg sync.WaitGroup
	var firstErr atomic.Value
	dataHeader := []byte("SSDATA1\n" + ack.SessionID + "\n")

	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dc, derr := dialer.DialContext(ctx, "tcp", addr)
			if derr != nil {
				firstErr.Store(derr.Error())
				return
			}
			defer dc.Close()
			if _, werr := dc.Write(dataHeader); werr != nil {
				firstErr.Store(werr.Error())
				return
			}
			buf := make([]byte, builtinChunkSize)
			if reverse {
				_ = dc.SetReadDeadline(deadline.Add(2 * time.Second))
				for {
					n, rerr := dc.Read(buf)
					if n > 0 {
						totalBytes.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}
			_ = dc.SetWriteDeadline(deadline.Add(time.Second))
			for time.Now().Before(deadline) && ctx.Err() == nil {
				n, werr := dc.Write(buf)
				if n > 0 {
					totalBytes.Add(int64(n))
				}
				if werr != nil {
					if !errors.Is(werr, io.EOF) {
						firstErr.Store(werr.Error())
					}
					return
				}
			}
		}()
	}

	start := time.Now()
	wg.Wait()
	elapsedSec := time.Since(start).Seconds()
	if elapsedSec <= 0 {
		elapsedSec = 0.001
	}

	nBytes := totalBytes.Load()
	if nBytes == 0 {
		if msg, ok := firstErr.Load().(string); ok && msg != "" {
			return protocol.ForwardIperf3ResultPayload{TaskID: taskID, Engine: EngineBuiltinTCP, Error: msg}
		}
	}
	mbps := round2((float64(nBytes) * 8.0 / elapsedSec) / 1_000_000.0)
	res := protocol.ForwardIperf3ResultPayload{
		TaskID: taskID,
		OK:     true,
		Engine: EngineBuiltinTCP,
		Bytes:  nBytes,
		RTTMs:  rttMs,
	}
	if reverse {
		res.MbpsDown = mbps
	} else {
		res.MbpsUp = mbps
	}
	return res
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func clampInt(v, def, minVal, maxVal int) int {
	if v <= 0 {
		v = def
	}
	if v < minVal {
		v = minVal
	}
	if v > maxVal {
		v = maxVal
	}
	return v
}

func randomHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func pickFreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
