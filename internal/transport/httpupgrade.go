package transport

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// IsHTTPUpgrade reports whether r is an Xray/v2ray HTTPUpgrade request:
// Connection: Upgrade, Upgrade: websocket, WITHOUT Sec-WebSocket-Key.
func IsHTTPUpgrade(r *http.Request) bool {
	return headerContainsToken(r.Header, "Connection", "upgrade") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") &&
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == ""
}

// UpgradeHTTPUpgrade replies with 101 Switching Protocols and returns the raw TCP stream.
func UpgradeHTTPUpgrade(w http.ResponseWriter, r *http.Request) (*BufferedConn, error) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("httpupgrade: response writer does not support hijacking")
	}

	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("httpupgrade: hijack failed: %w", err)
	}

	const resp = "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("httpupgrade: write handshake: %w", err)
	}

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	return &BufferedConn{
		conn: conn,
		br:   brw.Reader,
	}, nil
}

// BufferedConn wraps a hijacked net.Conn so any early pipelined bytes already
// buffered in bufio.Reader are drained before reading directly from the socket.
type BufferedConn struct {
	conn net.Conn
	br   *bufio.Reader
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.br.Buffered() > 0 {
		return c.br.Read(p)
	}
	return c.conn.Read(p)
}

func (c *BufferedConn) Write(p []byte) (int, error) {
	return c.conn.Write(p)
}

func (c *BufferedConn) Close() error {
	return c.conn.Close()
}

func (c *BufferedConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}
