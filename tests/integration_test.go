package tests

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hout-vless/internal/config"
	"hout-vless/internal/links"
	"hout-vless/internal/server"
	"hout-vless/internal/vless"
)

func startTCPEcho(t *testing.T) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T) (string, uint16, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], raddr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint16(addr.Port), func() { _ = pc.Close() }
}

func startTestServer(t *testing.T) (*server.Server, *config.Config, [16]byte) {
	t.Helper()
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "fullchain.pem")
	keyFile := filepath.Join(tmpDir, "privkey.pem")
	if err := server.GenerateSelfSigned(certFile, keyFile, []string{"vpn.test.local", "127.0.0.1"}, 7); err != nil {
		t.Fatalf("generate self-signed cert: %v", err)
	}

	uuidStr, err := config.GenerateUUID()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	rawUUID, err := config.ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("parse uuid: %v", err)
	}

	cfg := &config.Config{
		LogLevel:    "error",
		AdminListen: "127.0.0.1:0",
		HTTP: config.HTTPConfig{
			Enabled: true,
			Listen:  "127.0.0.1:0",
		},
		HTTPS: config.HTTPSConfig{
			Enabled:  true,
			Listen:   "127.0.0.1:0",
			CertFile: certFile,
			KeyFile:  keyFile,
		},
		Transports: config.TransportConfig{
			Host:            "vpn.test.local",
			WSPath:          "/ws",
			HTTPUpgradePath: "/upgrade",
			XHTTPPath:       "/xhttp",
			AllowUDP:        true,
			DialTimeoutSec:  5,
			IdleTimeoutSec:  30,
		},
		Decoy: config.DecoyConfig{
			Mode:  "static",
			Title: "Decoy Site",
		},
		Users: []config.UserConfig{
			{
				Name:    "tester",
				UUID:    uuidStr,
				Enabled: true,
			},
		},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, cfg, rawUUID
}

// Helper: minimal masked client->server WebSocket frame writer and unmasked reader.
func writeClientWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(masked)
	return err
}

func readServerWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0F
	l := uint64(hdr[1] & 0x7F)
	switch l {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		l = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		l = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, l)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return op, payload, nil
}

func dialServer(t *testing.T, addr string, useTLS bool) net.Conn {
	t.Helper()
	if !useTLS {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial http %s: %v", addr, err)
		}
		return c
	}
	c, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "vpn.test.local",
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("dial https %s: %v", addr, err)
	}
	return c
}

func TestVLESSWebSocketHTTPAndHTTPS(t *testing.T) {
	srv, _, rawUUID := startTestServer(t)
	echoIP, echoPort, stopEcho := startTCPEcho(t)
	defer stopEcho()

	for _, tc := range []struct {
		name      string
		addr      string
		useTLS    bool
		earlyData bool
	}{
		{"HTTP-WS", srv.HTTPAddr(), false, false},
		{"HTTPS-WS", srv.HTTPSAddr(), true, false},
		{"HTTPS-WS-EarlyData", srv.HTTPSAddr(), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := dialServer(t, tc.addr, tc.useTLS)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			hdr, err := vless.EncodeRequestHeader(rawUUID, vless.CmdTCP, echoIP, echoPort)
			if err != nil {
				t.Fatalf("encode header: %v", err)
			}
			msg := []byte("hello from " + tc.name)

			extraHeader := ""
			if tc.earlyData {
				ed := append(append([]byte(nil), hdr...), msg...)
				extraHeader = "Sec-WebSocket-Protocol: " + base64.RawURLEncoding.EncodeToString(ed) + "\r\n"
			}

			req := "GET /ws HTTP/1.1\r\n" +
				"Host: vpn.test.local\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				extraHeader + "\r\n"
			if _, err := conn.Write([]byte(req)); err != nil {
				t.Fatalf("write upgrade: %v", err)
			}

			br := bufio.NewReader(conn)
			statusLine, err := br.ReadString('\n')
			if err != nil || !strings.Contains(statusLine, "101") {
				t.Fatalf("expected 101 Switching Protocols, got %q (err=%v)", statusLine, err)
			}
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read headers: %v", err)
				}
				if line == "\r\n" {
					break
				}
			}

			if !tc.earlyData {
				payload := append(append([]byte(nil), hdr...), msg...)
				if err := writeClientWSFrame(conn, 0x02, payload); err != nil {
					t.Fatalf("write ws frame: %v", err)
				}
			}

			// Test ping -> pong handling while connected
			if err := writeClientWSFrame(conn, 0x09, []byte("ping!")); err != nil {
				t.Fatalf("write ping: %v", err)
			}

			var received bytes.Buffer
			gotPong := false
			for received.Len() < 2+len(msg) || !gotPong {
				op, data, err := readServerWSFrame(br)
				if err != nil {
					t.Fatalf("read ws frame: %v", err)
				}
				if op == 0x0A {
					if string(data) != "ping!" {
						t.Fatalf("unexpected pong payload %q", string(data))
					}
					gotPong = true
					continue
				}
				received.Write(data)
			}

			got := received.Bytes()
			if got[0] != 0x00 || got[1] != 0x00 {
				t.Fatalf("invalid VLESS response header: %x", got[:2])
			}
			if !bytes.Equal(got[2:], msg) {
				t.Fatalf("echo mismatch: got %q, want %q", got[2:], msg)
			}
		})
	}
}

func TestVLESSUDPOverWebSocket(t *testing.T) {
	srv, _, rawUUID := startTestServer(t)
	udpIP, udpPort, stopUDP := startUDPEcho(t)
	defer stopUDP()

	conn := dialServer(t, srv.HTTPSAddr(), true)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	req := "GET /ws HTTP/1.1\r\n" +
		"Host: vpn.test.local\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	_, _ = conn.Write([]byte(req))

	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	hdr, err := vless.EncodeRequestHeader(rawUUID, vless.CmdUDP, udpIP, udpPort)
	if err != nil {
		t.Fatalf("encode udp header: %v", err)
	}
	var pktBuf bytes.Buffer
	pktBuf.Write(hdr)
	want := []byte("udp-datagram-payload-123")
	if err := vless.WriteUDPPacket(&pktBuf, want); err != nil {
		t.Fatalf("write udp packet: %v", err)
	}
	if err := writeClientWSFrame(conn, 0x02, pktBuf.Bytes()); err != nil {
		t.Fatalf("send ws udp frame: %v", err)
	}

	_, data, err := readServerWSFrame(br)
	if err != nil {
		t.Fatalf("read ws udp resp: %v", err)
	}
	if len(data) < 4 || data[0] != 0x00 || data[1] != 0x00 {
		t.Fatalf("invalid VLESS UDP response: %x", data)
	}
	pktLen := int(binary.BigEndian.Uint16(data[2:4]))
	got := data[4 : 4+pktLen]
	if !bytes.Equal(got, want) {
		t.Fatalf("udp echo mismatch: got %q, want %q", got, want)
	}
}

func TestVLESSHTTPUpgradeHTTPAndHTTPS(t *testing.T) {
	srv, _, rawUUID := startTestServer(t)
	echoIP, echoPort, stopEcho := startTCPEcho(t)
	defer stopEcho()

	for _, tc := range []struct {
		name   string
		addr   string
		useTLS bool
	}{
		{"HTTP-HTTPUpgrade", srv.HTTPAddr(), false},
		{"HTTPS-HTTPUpgrade", srv.HTTPSAddr(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := dialServer(t, tc.addr, tc.useTLS)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			req := "GET /upgrade HTTP/1.1\r\n" +
				"Host: vpn.test.local\r\n" +
				"Connection: Upgrade\r\n" +
				"Upgrade: websocket\r\n\r\n"
			if _, err := conn.Write([]byte(req)); err != nil {
				t.Fatalf("write upgrade: %v", err)
			}

			br := bufio.NewReader(conn)
			statusLine, err := br.ReadString('\n')
			if err != nil || !strings.Contains(statusLine, "101") {
				t.Fatalf("expected 101, got %q (err=%v)", statusLine, err)
			}
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read headers: %v", err)
				}
				if line == "\r\n" {
					break
				}
			}

			hdr, _ := vless.EncodeRequestHeader(rawUUID, vless.CmdTCP, echoIP, echoPort)
			msg := []byte("httpupgrade raw tcp stream test")
			_, _ = conn.Write(append(hdr, msg...))

			resp := make([]byte, 2+len(msg))
			if _, err := io.ReadFull(br, resp); err != nil {
				t.Fatalf("read response: %v", err)
			}
			if resp[0] != 0x00 || resp[1] != 0x00 || !bytes.Equal(resp[2:], msg) {
				t.Fatalf("unexpected response: %x / %q", resp[:2], resp[2:])
			}
		})
	}
}

func TestVLESSXHTTPStreamOneAndPacketUp(t *testing.T) {
	srv, _, rawUUID := startTestServer(t)
	echoIP, echoPort, stopEcho := startTCPEcho(t)
	defer stopEcho()

	tlsClient := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "vpn.test.local",
			},
		},
		Timeout: 5 * time.Second,
	}

	t.Run("XHTTP-StreamOne-HTTP2", func(t *testing.T) {
		pr, pw := io.Pipe()
		req, err := http.NewRequest(http.MethodPost, "https://"+srv.HTTPSAddr()+"/xhttp", pr)
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Host = "vpn.test.local"

		hdr, _ := vless.EncodeRequestHeader(rawUUID, vless.CmdTCP, echoIP, echoPort)
		msg := []byte("hello over xhttp stream-one h2")

		go func() {
			_, _ = pw.Write(hdr)
			_, _ = pw.Write(msg)
			_ = pw.Close()
		}()

		resp, err := tlsClient.Do(req)
		if err != nil {
			t.Fatalf("xhttp stream-one failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if resp.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 on TLS, got %s", resp.Proto)
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if len(body) < 2 || body[0] != 0x00 || body[1] != 0x00 || !bytes.Equal(body[2:], msg) {
			t.Fatalf("xhttp stream-one mismatch: %x / %q", body, string(body))
		}
	})

	t.Run("XHTTP-PacketUp-OutOfOrder", func(t *testing.T) {
		sessionID := "sess-out-of-order-01"
		base := "http://" + srv.HTTPAddr() + "/xhttp/" + sessionID
		httpClient := &http.Client{Timeout: 5 * time.Second}

		// Start GET downlink
		getReq, _ := http.NewRequest(http.MethodGet, base, nil)
		getReq.Host = "vpn.test.local"

		downRespCh := make(chan *http.Response, 1)
		go func() {
			resp, err := httpClient.Do(getReq)
			if err == nil {
				downRespCh <- resp
			}
		}()

		hdr, _ := vless.EncodeRequestHeader(rawUUID, vless.CmdTCP, echoIP, echoPort)
		part1 := []byte("FIRST_CHUNK_")
		part2 := []byte("SECOND_CHUNK")

		// Intentionally send seq 1 BEFORE seq 0 to verify in-order reassembly!
		postSeq := func(seq int, data []byte) {
			req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/%d", base, seq), bytes.NewReader(data))
			req.Host = "vpn.test.local"
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Errorf("post seq %d: %v", seq, err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("post seq %d status %d", seq, resp.StatusCode)
			}
		}

		postSeq(1, part2)
		postSeq(0, append(hdr, part1...))

		var downResp *http.Response
		select {
		case downResp = <-downRespCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for xhttp downlink response")
		}
		defer downResp.Body.Close()

		want := append(append([]byte(nil), part1...), part2...)
		got := make([]byte, 2+len(want))
		if _, err := io.ReadFull(downResp.Body, got); err != nil {
			t.Fatalf("read downlink: %v", err)
		}
		if got[0] != 0x00 || got[1] != 0x00 || !bytes.Equal(got[2:], want) {
			t.Fatalf("packet-up mismatch: got %q, want %q", got[2:], want)
		}
	})
}

func TestDecoyHostCheckAuthAndStats(t *testing.T) {
	srv, cfg, _ := startTestServer(t)
	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Normal browser GET / gets decoy HTML
	resp, err := client.Get("http://" + srv.HTTPAddr() + "/")
	if err != nil {
		t.Fatalf("decoy get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Decoy Site") {
		t.Fatalf("unexpected decoy response: %d %q", resp.StatusCode, string(body))
	}

	// 2. Wrong Host header to /ws gets decoy 404 (not WebSocket upgrade)
	req, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/ws", nil)
	req.Host = "wrong-host.example"
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("wrong host ws probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 decoy for wrong Host on /ws, got %d", resp.StatusCode)
	}

	// 3. Admin /stats returns JSON with user list
	resp, err = client.Get("http://" + srv.AdminAddr() + "/stats")
	if err != nil {
		t.Fatalf("admin stats: %v", err)
	}
	var st server.StatsResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	_ = resp.Body.Close()
	if len(st.Users) != 1 || st.Users[0].Name != "tester" {
		t.Fatalf("unexpected stats users: %+v", st.Users)
	}

	// 4. Generated vless:// links cover all 6 combinations (3 transports x HTTP & HTTP+TLS)
	generated := links.Generate(cfg, "vpn.test.local", "")
	if len(generated) != 6 {
		t.Fatalf("expected 6 generated links, got %d", len(generated))
	}
	for _, entry := range generated {
		if !strings.HasPrefix(entry.URI, "vless://") {
			t.Fatalf("invalid link URI: %q", entry.URI)
		}
	}
}

func TestAutoTLSConfigAndHTTPPassthrough(t *testing.T) {
	uuidStr, err := config.GenerateUUID()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}

	// Reject IP address for auto_tls
	badCfg := &config.Config{
		HTTP:  config.HTTPConfig{Enabled: true, Listen: "127.0.0.1:0"},
		HTTPS: config.HTTPSConfig{Enabled: true, Listen: "127.0.0.1:0", AutoTLS: true, AutoDomains: []string{"1.2.3.4"}},
		Transports: config.TransportConfig{
			WSPath: "/ws",
		},
		Users: []config.UserConfig{{Name: "u", UUID: uuidStr, Enabled: true}},
	}
	badCfg.ApplyDefaults()
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected validation error for IP in auto_tls_domains")
	}

	// Valid auto_tls config (deriving domain from transports.host) starts cleanly
	// and keeps HTTP :80 decoy & VLESS working alongside autocert HTTP-01 handler.
	cacheDir := filepath.Join(t.TempDir(), "acme-cache")
	cfg := &config.Config{
		LogLevel: "error",
		HTTP:     config.HTTPConfig{Enabled: true, Listen: "127.0.0.1:0"},
		HTTPS: config.HTTPSConfig{
			Enabled:      true,
			Listen:       "127.0.0.1:0",
			AutoTLS:      true,
			AutoCacheDir: cacheDir,
		},
		Transports: config.TransportConfig{
			Host:   "vpn.example.com",
			WSPath: "/ws",
		},
		Decoy: config.DecoyConfig{Mode: "static", Title: "AutoTLS Decoy"},
		Users: []config.UserConfig{{Name: "u", UUID: uuidStr, Enabled: true}},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid auto_tls config rejected: %v", err)
	}

	srv, err := server.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("server.New with auto_tls: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start with auto_tls: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	resp, err := http.Get("http://" + srv.HTTPAddr() + "/")
	if err != nil {
		t.Fatalf("http get with auto_tls: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "AutoTLS Decoy") {
		t.Fatalf("expected decoy passthrough on HTTP with Auto-TLS, got %d %q", resp.StatusCode, string(body))
	}
}
