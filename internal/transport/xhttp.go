package transport

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	xhttpMaxPendingSeqs  = 64
	xhttpMaxPacketBytes  = 1 * 1024 * 1024 // 1 MiB per packet-up POST
	xhttpSessionIdleWait = 30 * time.Second
)

// StreamCallback is called by XHTTPManager once an XHTTP bidirectional stream is ready.
type StreamCallback func(ctx context.Context, stream io.ReadWriteCloser, transportName, remoteAddr string) error

// XHTTPManager implements Xray-compatible XHTTP / SplitHTTP over HTTP/1.1 and HTTP/2:
//   - POST <basePath>                  -> stream-one (single full-duplex streaming POST)
//   - GET  <basePath>/<sessionID>      -> split downlink (pairs with stream-up / packet-up)
//   - POST <basePath>/<sessionID>      -> stream-up uplink
//   - POST <basePath>/<sessionID>/<seq> -> packet-up sequenced uplink (0, 1, 2...)
type XHTTPManager struct {
	basePath string
	onStream StreamCallback
	logger   *slog.Logger

	mu       sync.Mutex
	sessions map[string]*xhttpSession
}

// NewXHTTPManager creates an XHTTP transport handler mounted at basePath.
func NewXHTTPManager(basePath string, onStream StreamCallback, logger *slog.Logger) *XHTTPManager {
	if logger == nil {
		logger = slog.Default()
	}
	return &XHTTPManager{
		basePath: strings.TrimRight(basePath, "/"),
		onStream: onStream,
		logger:   logger,
		sessions: make(map[string]*xhttpSession),
	}
}

// MatchPath reports whether reqPath targets this XHTTP endpoint.
func (m *XHTTPManager) MatchPath(reqPath string) bool {
	if m.basePath == "" {
		return false
	}
	return reqPath == m.basePath || strings.HasPrefix(reqPath, m.basePath+"/")
}

// ServeHTTP dispatches stream-one, stream-up, packet-up, and split downlink requests.
func (m *XHTTPManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, m.basePath)
	rel = strings.Trim(rel, "/")

	// Case 1: stream-one -> POST <basePath>
	if rel == "" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		m.handleStreamOne(w, r)
		return
	}

	parts := strings.Split(rel, "/")
	if len(parts) > 2 {
		http.NotFound(w, r)
		return
	}

	sessionID := parts[0]
	if len(sessionID) == 0 || len(sessionID) > 128 {
		http.Error(w, "invalid session", http.StatusBadRequest)
		return
	}

	// Case 2: Split downlink -> GET <basePath>/<sessionID>
	if r.Method == http.MethodGet && len(parts) == 1 {
		m.handleDownlink(w, r, sessionID)
		return
	}

	// Case 3: stream-up -> POST <basePath>/<sessionID>
	if r.Method == http.MethodPost && len(parts) == 1 {
		m.handleStreamUp(w, r, sessionID)
		return
	}

	// Case 4: packet-up -> POST <basePath>/<sessionID>/<seq>
	if r.Method == http.MethodPost && len(parts) == 2 {
		seq, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			http.Error(w, "invalid sequence number", http.StatusBadRequest)
			return
		}
		m.handlePacketUp(w, r, sessionID, seq)
		return
	}

	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func writeXHTTPHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (m *XHTTPManager) handleStreamOne(w http.ResponseWriter, r *http.Request) {
	writeXHTTPHeaders(w)
	stream := &httpStreamConn{
		r:       r.Body,
		w:       w,
		flusher: asFlusher(w),
		cancel:  func() { _ = r.Body.Close() },
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-r.Context().Done():
			_ = stream.Close()
		case <-done:
		}
	}()
	_ = m.onStream(r.Context(), stream, "xhttp-stream-one", r.RemoteAddr)
}

func (m *XHTTPManager) getOrCreateSession(id string) *xhttpSession {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s, ok := m.sessions[id]; ok {
		return s
	}

	pr, pw := io.Pipe()
	s := &xhttpSession{
		id:      id,
		uplinkR: pr,
		uplinkW: pw,
		pending: make(map[uint64][]byte),
	}
	m.sessions[id] = s

	// Clean up orphaned sessions if the matching GET/POST never arrives.
	time.AfterFunc(xhttpSessionIdleWait, func() {
		s.mu.Lock()
		started := s.started
		s.mu.Unlock()
		if !started {
			m.removeSession(id, s)
			s.closeAll()
		}
	})

	return s
}

func (m *XHTTPManager) removeSession(id string, s *xhttpSession) {
	m.mu.Lock()
	if cur, ok := m.sessions[id]; ok && cur == s {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
}

func (m *XHTTPManager) handleDownlink(w http.ResponseWriter, r *http.Request, sessionID string) {
	s := m.getOrCreateSession(sessionID)

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		http.Error(w, "duplicate downlink", http.StatusConflict)
		return
	}
	s.started = true
	s.mu.Unlock()

	defer func() {
		m.removeSession(sessionID, s)
		s.closeAll()
	}()

	writeXHTTPHeaders(w)

	stream := &httpStreamConn{
		r:       s.uplinkR,
		w:       w,
		flusher: asFlusher(w),
		cancel:  s.closeAll,
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-r.Context().Done():
			_ = stream.Close()
		case <-done:
		}
	}()

	_ = m.onStream(r.Context(), stream, "xhttp-split", r.RemoteAddr)
}

func (m *XHTTPManager) handleStreamUp(w http.ResponseWriter, r *http.Request, sessionID string) {
	s := m.getOrCreateSession(sessionID)
	defer r.Body.Close()

	_, err := io.Copy(s.uplinkW, r.Body)
	_ = s.uplinkW.Close()

	if err != nil && !errors.Is(err, io.ErrClosedPipe) {
		http.Error(w, "stream closed", http.StatusGone)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (m *XHTTPManager) handlePacketUp(w http.ResponseWriter, r *http.Request, sessionID string, seq uint64) {
	s := m.getOrCreateSession(sessionID)
	defer r.Body.Close()

	data, err := io.ReadAll(io.LimitReader(r.Body, xhttpMaxPacketBytes+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(data) > xhttpMaxPacketBytes {
		http.Error(w, "packet too large", http.StatusRequestEntityTooLarge)
		return
	}

	if err := s.pushPacket(seq, data); err != nil {
		http.Error(w, err.Error(), http.StatusGone)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

type xhttpSession struct {
	id      string
	uplinkR *io.PipeReader
	uplinkW *io.PipeWriter

	mu        sync.Mutex
	started   bool
	closed    bool
	nextSeq   uint64
	pending   map[uint64][]byte
	writeLock sync.Mutex
}

func (s *xhttpSession) pushPacket(seq uint64, data []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("session closed")
	}
	if seq < s.nextSeq {
		s.mu.Unlock()
		return nil // duplicate/retransmitted packet
	}
	if len(s.pending) >= xhttpMaxPendingSeqs {
		s.mu.Unlock()
		return errors.New("too many out-of-order packets")
	}
	s.pending[seq] = data
	s.mu.Unlock()

	// Serialize ordered delivery using writeLock (lock hierarchy: writeLock -> mu).
	s.writeLock.Lock()
	defer s.writeLock.Unlock()

	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return errors.New("session closed")
		}
		chunk, ok := s.pending[s.nextSeq]
		if !ok {
			s.mu.Unlock()
			return nil
		}
		delete(s.pending, s.nextSeq)
		s.nextSeq++
		s.mu.Unlock()

		if len(chunk) == 0 {
			continue
		}
		if _, err := s.uplinkW.Write(chunk); err != nil {
			return err
		}
	}
}

func (s *xhttpSession) closeAll() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.pending = nil
	s.mu.Unlock()

	_ = s.uplinkR.Close()
	_ = s.uplinkW.Close()
}

type httpStreamConn struct {
	r       io.ReadCloser
	w       http.ResponseWriter
	flusher http.Flusher
	cancel  func()

	writeMu   sync.Mutex
	closed    bool
	closeOnce sync.Once
}

func (c *httpStreamConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *httpStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := c.w.Write(p)
	if c.flusher != nil {
		c.flusher.Flush()
	}
	return n, err
}

func (c *httpStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		if c.cancel != nil {
			c.cancel()
		}
	})
	return nil
}

func asFlusher(w http.ResponseWriter) http.Flusher {
	if f, ok := w.(http.Flusher); ok {
		return f
	}
	return nil
}
