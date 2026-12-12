package vless

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	tcpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
	udpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, MaxUDPPacketSize)
			return &b
		},
	}
)

// HandlerConfig holds runtime timeouts and policy settings for VLESS sessions.
type HandlerConfig struct {
	AllowUDP    bool
	DialTimeout time.Duration
	IdleTimeout time.Duration
}

// Handler processes incoming VLESS streams over any transport (WS, HTTPUpgrade, XHTTP).
type Handler struct {
	Store  *UserStore
	Logger *slog.Logger

	mu  sync.RWMutex
	cfg HandlerConfig

	totalActive atomic.Int64
	totalConns  atomic.Int64
}

// NewHandler creates a VLESS session handler.
func NewHandler(store *UserStore, cfg HandlerConfig, logger *slog.Logger) *Handler {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		Store:  store,
		Logger: logger,
		cfg:    cfg,
	}
}

// UpdateConfig hot-reloads handler settings.
func (h *Handler) UpdateConfig(cfg HandlerConfig) {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	h.mu.Lock()
	h.cfg = cfg
	h.mu.Unlock()
}

func (h *Handler) getConfig() HandlerConfig {
	h.mu.RLock()
	c := h.cfg
	h.mu.RUnlock()
	return c
}

// ActiveConnections returns total active VLESS sessions across all users.
func (h *Handler) ActiveConnections() int64 { return h.totalActive.Load() }

// TotalConnections returns cumulative VLESS sessions since start.
func (h *Handler) TotalConnections() int64 { return h.totalConns.Load() }

// HandleStream decodes a VLESS request from stream, authenticates the user,
// dials the target, and relays TCP or UDP traffic until completion.
func (h *Handler) HandleStream(ctx context.Context, stream io.ReadWriteCloser, transportName, remoteAddr string) error {
	defer stream.Close()

	cfg := h.getConfig()

	hdr, err := ReadRequestHeader(stream)
	if err != nil {
		h.Logger.Debug("failed to read vless header", "transport", transportName, "remote", remoteAddr, "err", err)
		return err
	}

	user, err := h.Store.Authenticate(hdr.UUID)
	if err != nil {
		h.Logger.Warn("vless auth rejected", "transport", transportName, "remote", remoteAddr, "err", err)
		return err
	}

	if hdr.Command == CmdUDP && !cfg.AllowUDP {
		h.Logger.Debug("vless udp rejected by policy", "user", user.Name, "target", hdr.TargetAddr())
		return errors.New("vless: udp disabled")
	}

	user.ActiveConns.Add(1)
	user.TotalConns.Add(1)
	h.totalActive.Add(1)
	h.totalConns.Add(1)
	defer func() {
		user.ActiveConns.Add(-1)
		h.totalActive.Add(-1)
	}()

	targetAddr := hdr.TargetAddr()
	h.Logger.Debug("vless connect",
		"user", user.Name,
		"transport", transportName,
		"cmd", hdr.Command,
		"target", targetAddr,
		"remote", remoteAddr,
	)

	switch hdr.Command {
	case CmdTCP:
		return h.relayTCP(ctx, stream, hdr, user, cfg)
	case CmdUDP:
		return h.relayUDP(ctx, stream, hdr, user, cfg)
	default:
		return ErrUnsupportedCommand
	}
}

type closeWriter interface {
	CloseWrite() error
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

func (h *Handler) relayTCP(ctx context.Context, client io.ReadWriteCloser, hdr *RequestHeader, user *UserState, cfg HandlerConfig) error {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	target, err := dialer.DialContext(ctx, "tcp", hdr.TargetAddr())
	if err != nil {
		h.Logger.Debug("vless tcp dial failed", "user", user.Name, "target", hdr.TargetAddr(), "err", err)
		return err
	}
	defer target.Close()

	if tcpConn, ok := target.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	stopWatch := context.AfterFunc(ctx, func() {
		_ = target.Close()
		_ = client.Close()
	})
	defer stopWatch()

	respWriter := NewResponseWriter(client, hdr.Version)

	var wg sync.WaitGroup
	wg.Add(1)

	// Uplink: client -> target
	go func() {
		defer wg.Done()
		bufPtr := tcpBufPool.Get().(*[]byte)
		defer tcpBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			if cfg.IdleTimeout > 0 {
				if rd, ok := client.(readDeadliner); ok {
					_ = rd.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))
				}
			}
			n, rerr := client.Read(buf)
			if n > 0 {
				if cfg.IdleTimeout > 0 {
					_ = target.SetWriteDeadline(time.Now().Add(cfg.IdleTimeout))
				}
				wn, werr := target.Write(buf[:n])
				if wn > 0 {
					user.BytesUp.Add(int64(wn))
					user.LastActiveUnix.Store(time.Now().Unix())
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := target.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Downlink: target -> client (prepends VLESS response header [0x00, 0x00] on first write)
	bufPtr := tcpBufPool.Get().(*[]byte)
	defer tcpBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		if cfg.IdleTimeout > 0 {
			_ = target.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))
		}
		n, rerr := target.Read(buf)
		if n > 0 {
			wn, werr := respWriter.Write(buf[:n])
			if wn > 0 {
				user.BytesDown.Add(int64(wn))
				user.LastActiveUnix.Store(time.Now().Unix())
			}
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	// Ensure header was sent even if target closed with 0 bytes.
	_ = respWriter.EnsureHeaderSent()

	// Signal uplink reader to finish cleanly without leaking goroutines.
	_ = client.Close()
	wg.Wait()
	return nil
}

func (h *Handler) relayUDP(ctx context.Context, client io.ReadWriteCloser, hdr *RequestHeader, user *UserState, cfg HandlerConfig) error {
	dialer := &net.Dialer{Timeout: cfg.DialTimeout}
	target, err := dialer.DialContext(ctx, "udp", hdr.TargetAddr())
	if err != nil {
		h.Logger.Debug("vless udp dial failed", "user", user.Name, "target", hdr.TargetAddr(), "err", err)
		return err
	}
	defer target.Close()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = target.Close()
		_ = client.Close()
	})
	defer stopWatch()

	respWriter := NewResponseWriter(client, hdr.Version)
	udpIdle := cfg.IdleTimeout
	if udpIdle > 2*time.Minute {
		udpIdle = 2 * time.Minute
	}

	var wg sync.WaitGroup
	wg.Add(1)

	// Uplink: VLESS framed UDP packets from client -> target UDP socket
	go func() {
		defer wg.Done()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			if rd, ok := client.(readDeadliner); ok {
				_ = rd.SetReadDeadline(time.Now().Add(udpIdle))
			}
			n, rerr := ReadUDPPacket(client, buf)
			if rerr != nil {
				break
			}
			_ = target.SetWriteDeadline(time.Now().Add(udpIdle))
			wn, werr := target.Write(buf[:n])
			if wn > 0 {
				user.BytesUp.Add(int64(wn))
				user.LastActiveUnix.Store(time.Now().Unix())
			}
			if werr != nil {
				break
			}
		}
		_ = target.Close()
	}()

	// Downlink: UDP datagrams from target -> VLESS framed UDP packets to client
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		_ = target.SetReadDeadline(time.Now().Add(udpIdle))
		n, rerr := target.Read(buf)
		if n > 0 {
			if werr := WriteUDPPacket(respWriter, buf[:n]); werr != nil {
				break
			}
			user.BytesDown.Add(int64(n))
			user.LastActiveUnix.Store(time.Now().Unix())
		}
		if rerr != nil {
			break
		}
	}

	_ = client.Close()
	wg.Wait()
	return nil
}
