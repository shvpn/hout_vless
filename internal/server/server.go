package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hout-vless/internal/config"
	"hout-vless/internal/transport"
	"hout-vless/internal/vless"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Server coordinates the HTTP (:80), HTTP+TLS (:443), and optional local admin listeners.
type Server struct {
	mu           sync.RWMutex
	cfg          *config.Config
	store        *vless.UserStore
	vlessHandler *vless.Handler
	xhttpManager *transport.XHTTPManager
	decoyHandler http.Handler
	certReloader *CertReloader
	autocertMgr  *autocert.Manager
	logger       *slog.Logger
	startedAt    time.Time

	httpSrv  *http.Server
	httpsSrv *http.Server
	adminSrv *http.Server

	httpLn  net.Listener
	httpsLn net.Listener
	adminLn net.Listener

	baseCtx    context.Context
	baseCancel context.CancelFunc

	onReloadFunc func() error
}

// StatsResponse is returned by the localhost admin /stats endpoint.
type StatsResponse struct {
	StartedAtUnix int64             `json:"started_at_unix"`
	UptimeSeconds int64             `json:"uptime_seconds"`
	ActiveConns   int64             `json:"active_conns"`
	TotalConns    int64             `json:"total_conns"`
	Users         []vless.UserStats `json:"users"`
}

// New constructs a Server from cfg without binding sockets yet.
func New(cfg *config.Config, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	store, err := vless.NewUserStore(cfg.Users)
	if err != nil {
		return nil, err
	}

	vh := vless.NewHandler(store, vless.HandlerConfig{
		AllowUDP:    cfg.Transports.AllowUDP,
		DialTimeout: time.Duration(cfg.Transports.DialTimeoutSec) * time.Second,
		IdleTimeout: time.Duration(cfg.Transports.IdleTimeoutSec) * time.Second,
	}, logger)

	decoy, err := buildDecoyHandler(cfg.Decoy)
	if err != nil {
		return nil, err
	}

	var reloader *CertReloader
	var acmeMgr *autocert.Manager
	if cfg.HTTPS.Enabled {
		if cfg.HTTPS.AutoTLS {
			if err := os.MkdirAll(cfg.HTTPS.AutoCacheDir, 0o700); err != nil {
				return nil, fmt.Errorf("create auto_tls cache dir %q: %w", cfg.HTTPS.AutoCacheDir, err)
			}
			domains := cfg.EffectiveAutoTLSDomains()
			acmeMgr = &autocert.Manager{
				Prompt:     autocert.AcceptTOS,
				HostPolicy: autocert.HostWhitelist(domains...),
				Cache:      autocert.DirCache(cfg.HTTPS.AutoCacheDir),
				Email:      cfg.HTTPS.AutoEmail,
			}
			logger.Info("Let's Encrypt Auto-TLS enabled", "domains", domains, "cache_dir", cfg.HTTPS.AutoCacheDir)
		} else {
			reloader, err = NewCertReloader(cfg.HTTPS.CertFile, cfg.HTTPS.KeyFile, logger)
			if err != nil {
				return nil, fmt.Errorf("init HTTPS TLS certificate: %w", err)
			}
		}
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:          cfg,
		store:        store,
		vlessHandler: vh,
		decoyHandler: decoy,
		certReloader: reloader,
		autocertMgr:  acmeMgr,
		logger:       logger,
		startedAt:    time.Now(),
		baseCtx:      baseCtx,
		baseCancel:   baseCancel,
	}

	if cfg.Transports.XHTTPPath != "" {
		s.xhttpManager = transport.NewXHTTPManager(cfg.Transports.XHTTPPath, vh.HandleStream, logger)
	}

	return s, nil
}

// SetReloadFunc registers a callback invoked on POST /reload from the admin API.
func (s *Server) SetReloadFunc(fn func() error) {
	s.mu.Lock()
	s.onReloadFunc = fn
	s.mu.Unlock()
}

// Reload hot-updates users, timeouts, decoy, and TLS certificates without dropping active connections.
func (s *Server) Reload(next *config.Config) error {
	if err := s.store.Reload(next.Users); err != nil {
		return err
	}
	s.vlessHandler.UpdateConfig(vless.HandlerConfig{
		AllowUDP:    next.Transports.AllowUDP,
		DialTimeout: time.Duration(next.Transports.DialTimeoutSec) * time.Second,
		IdleTimeout: time.Duration(next.Transports.IdleTimeoutSec) * time.Second,
	})

	decoy, err := buildDecoyHandler(next.Decoy)
	if err != nil {
		return err
	}

	var xhttpMgr *transport.XHTTPManager
	if next.Transports.XHTTPPath != "" {
		xhttpMgr = transport.NewXHTTPManager(next.Transports.XHTTPPath, s.vlessHandler.HandleStream, s.logger)
	}

	s.mu.Lock()
	s.cfg = next
	s.decoyHandler = decoy
	s.xhttpManager = xhttpMgr
	reloader := s.certReloader
	s.mu.Unlock()

	if reloader != nil {
		if err := reloader.Reload(); err != nil {
			s.logger.Warn("cert reload failed during config reload", "err", err)
		}
	}

	s.logger.Info("configuration reloaded", "users", len(next.Users))
	return nil
}

// Start binds all enabled listeners (HTTP, HTTP+TLS, Admin) and serves in background goroutines.
func (s *Server) Start() error {
	s.mu.RLock()
	cfg := s.cfg
	reloader := s.certReloader
	acmeMgr := s.autocertMgr
	s.mu.RUnlock()

	if cfg.HTTP.Enabled {
		ln, err := net.Listen("tcp", cfg.HTTP.Listen)
		if err != nil {
			return fmt.Errorf("listen http %q: %w", cfg.HTTP.Listen, err)
		}
		s.httpLn = ln
		var httpHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.serveRequest(w, r, false)
		})
		if acmeMgr != nil {
			// Intercept /.well-known/acme-challenge/ for Let's Encrypt HTTP-01 while
			// passing all other traffic (VLESS over HTTP & decoy) to httpHandler.
			httpHandler = acmeMgr.HTTPHandler(httpHandler)
		}
		s.httpSrv = &http.Server{
			Handler:           httpHandler,
			ReadHeaderTimeout: 15 * time.Second,
			BaseContext:       func(net.Listener) context.Context { return s.baseCtx },
		}
		s.logger.Info("HTTP VLESS listener started", "addr", ln.Addr().String())
		go func() {
			if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("http listener error", "err", err)
			}
		}()
	}

	if cfg.HTTPS.Enabled {
		rawLn, err := net.Listen("tcp", cfg.HTTPS.Listen)
		if err != nil {
			_ = s.Shutdown(context.Background())
			return fmt.Errorf("listen https %q: %w", cfg.HTTPS.Listen, err)
		}
		var tlsCfg *tls.Config
		if acmeMgr != nil {
			tlsCfg = &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: acmeMgr.GetCertificate,
				NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
			}
		} else {
			tlsCfg = &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.GetCertificate,
				NextProtos:     []string{"h2", "http/1.1"},
			}
		}
		tlsLn := tls.NewListener(rawLn, tlsCfg)
		s.httpsLn = tlsLn
		s.httpsSrv = &http.Server{
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveRequest(w, r, true) }),
			ReadHeaderTimeout: 15 * time.Second,
			TLSConfig:         tlsCfg,
			BaseContext:       func(net.Listener) context.Context { return s.baseCtx },
		}
		s.logger.Info("HTTP+TLS VLESS listener started", "addr", rawLn.Addr().String())
		go func() {
			if err := s.httpsSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("https listener error", "err", err)
			}
		}()
	}

	if cfg.AdminListen != "" {
		ln, err := net.Listen("tcp", cfg.AdminListen)
		if err != nil {
			_ = s.Shutdown(context.Background())
			return fmt.Errorf("listen admin %q: %w", cfg.AdminListen, err)
		}
		s.adminLn = ln
		mux := http.NewServeMux()
		mux.HandleFunc("GET /stats", s.handleAdminStats)
		mux.HandleFunc("POST /reload", s.handleAdminReload)
		s.adminSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		s.logger.Info("local admin API started", "addr", ln.Addr().String())
		go func() {
			if err := s.adminSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("admin listener error", "err", err)
			}
		}()
	}

	return nil
}

// HTTPAddr returns the bound HTTP listener address (useful in tests with ":0").
func (s *Server) HTTPAddr() string {
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// HTTPSAddr returns the bound HTTPS listener address (useful in tests with ":0").
func (s *Server) HTTPSAddr() string {
	if s.httpsLn == nil {
		return ""
	}
	return s.httpsLn.Addr().String()
}

// AdminAddr returns the bound admin API address.
func (s *Server) AdminAddr() string {
	if s.adminLn == nil {
		return ""
	}
	return s.adminLn.Addr().String()
}

// Stats returns a live snapshot of server & per-user stats.
func (s *Server) Stats() StatsResponse {
	return StatsResponse{
		StartedAtUnix: s.startedAt.Unix(),
		UptimeSeconds: int64(time.Since(s.startedAt).Seconds()),
		ActiveConns:   s.vlessHandler.ActiveConnections(),
		TotalConns:    s.vlessHandler.TotalConnections(),
		Users:         s.store.Snapshot(),
	}
}

// Shutdown gracefully closes all HTTP/HTTPS/admin servers.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.baseCancel != nil {
		s.baseCancel()
	}
	var firstErr error
	for _, srv := range []*http.Server{s.httpSrv, s.httpsSrv, s.adminSrv} {
		if srv == nil {
			continue
		}
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) serveRequest(w http.ResponseWriter, r *http.Request, isTLS bool) {
	s.mu.RLock()
	cfg := s.cfg
	xhttpMgr := s.xhttpManager
	decoy := s.decoyHandler
	s.mu.RUnlock()

	// Allow ACME HTTP-01 challenges on plaintext HTTP without stopping the server.
	if !isTLS && cfg.HTTP.ACMEWebroot != "" && strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		http.FileServer(http.Dir(cfg.HTTP.ACMEWebroot)).ServeHTTP(w, r)
		return
	}

	// Enforce optional Host header match before exposing any VLESS transport endpoint.
	if !hostMatches(cfg.Transports.Host, r.Host) {
		decoy.ServeHTTP(w, r)
		return
	}

	reqPath := r.URL.Path
	schemeTag := "http"
	if isTLS {
		schemeTag = "https"
	}

	// 1. WebSocket transport (RFC 6455, supports ?ed= early data)
	if cfg.Transports.WSPath != "" && reqPath == cfg.Transports.WSPath && transport.IsWebSocketUpgrade(r) {
		wsConn, err := transport.UpgradeWebSocket(w, r)
		if err != nil {
			s.logger.Debug("ws upgrade failed", "remote", r.RemoteAddr, "err", err)
			return
		}
		_ = s.vlessHandler.HandleStream(r.Context(), wsConn, "ws-"+schemeTag, r.RemoteAddr)
		return
	}

	// 2. HTTPUpgrade transport (RFC 9110 raw TCP upgrade without WS framing)
	if cfg.Transports.HTTPUpgradePath != "" && reqPath == cfg.Transports.HTTPUpgradePath && transport.IsHTTPUpgrade(r) {
		rawConn, err := transport.UpgradeHTTPUpgrade(w, r)
		if err != nil {
			s.logger.Debug("httpupgrade failed", "remote", r.RemoteAddr, "err", err)
			return
		}
		_ = s.vlessHandler.HandleStream(r.Context(), rawConn, "httpupgrade-"+schemeTag, r.RemoteAddr)
		return
	}

	// 3. XHTTP / SplitHTTP transport (stream-one, stream-up, packet-up)
	if xhttpMgr != nil && xhttpMgr.MatchPath(reqPath) {
		xhttpMgr.ServeHTTP(w, r)
		return
	}

	// 4. Everything else -> Decoy website camouflage
	decoy.ServeHTTP(w, r)
}

func (s *Server) handleAdminStats(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Stats())
}

func (s *Server) handleAdminReload(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	fn := s.onReloadFunc
	s.mu.RUnlock()

	if fn == nil {
		http.Error(w, "reload not configured", http.StatusNotImplemented)
		return
	}
	if err := fn(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"reloaded"}` + "\n"))
}

func hostMatches(expected, actual string) bool {
	if expected == "" {
		return true
	}
	host := actual
	if h, _, err := net.SplitHostPort(actual); err == nil {
		host = h
	}
	return strings.EqualFold(strings.TrimSpace(host), expected)
}

func buildDecoyHandler(cfg config.DecoyConfig) (http.Handler, error) {
	if cfg.Mode == "proxy" {
		target, err := url.Parse(cfg.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("parse decoy.proxy_url %q: %w", cfg.ProxyURL, err)
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
		origDirector := proxy.Director
		proxy.Director = func(r *http.Request) {
			origDirector(r)
			r.Host = target.Host
		}
		return proxy, nil
	}

	if cfg.StaticDir != "" {
		if st, err := os.Stat(cfg.StaticDir); err == nil && st.IsDir() {
			return http.FileServer(http.Dir(cfg.StaticDir)), nil
		}
	}

	title := html.EscapeString(cfg.Title)
	body := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:42rem;margin:12vh auto;padding:0 1.5rem;color:#222;line-height:1.6}h1{font-weight:600}</style>
</head>
<body><h1>%s</h1><p>Service online.</p></body>
</html>`, title, title)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}), nil
}
