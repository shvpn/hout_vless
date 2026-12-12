package transport

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	maxWSFramePayload = 4 * 1024 * 1024 // 4 MiB safety cap per frame
	wsFramePoolSize   = 32*1024 + 16
)

var wsFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, wsFramePoolSize)
		return &b
	},
}

// IsWebSocketUpgrade reports whether r is a standard RFC 6455 WebSocket upgrade request.
func IsWebSocketUpgrade(r *http.Request) bool {
	return headerContainsToken(r.Header, "Connection", "upgrade") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") &&
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != ""
}

// UpgradeWebSocket performs the RFC 6455 handshake on w/r and returns a stream-oriented WSConn.
// It also decodes optional Xray/v2ray early data (?ed=2048) from Sec-WebSocket-Protocol.
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("websocket: missing Sec-WebSocket-Key")
	}

	var earlyData []byte
	if edHeader := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")); edHeader != "" {
		if decoded, ok := decodeEarlyData(edHeader); ok {
			earlyData = decoded
		}
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("websocket: response writer does not support hijacking")
	}

	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("websocket: hijack failed: %w", err)
	}

	accept := computeWSAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket: write handshake: %w", err)
	}

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	return &WSConn{
		conn:       conn,
		br:         brw.Reader,
		earlyData:  earlyData,
		closeState: false,
	}, nil
}

// WSConn adapts an RFC 6455 WebSocket connection into a raw byte stream (io.ReadWriteCloser).
type WSConn struct {
	conn net.Conn
	br   *bufio.Reader

	earlyData []byte
	frameRem  int64
	frameMask [4]byte
	maskPos   int

	writeMu    sync.Mutex
	closeOnce  sync.Once
	closeState bool
}

// SetReadDeadline proxies to the underlying net.Conn.
func (c *WSConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// Read streams payload bytes across RFC 6455 binary/text/continuation frames.
func (c *WSConn) Read(p []byte) (int, error) {
	if len(c.earlyData) > 0 {
		n := copy(p, c.earlyData)
		c.earlyData = c.earlyData[n:]
		return n, nil
	}

	for c.frameRem == 0 {
		if err := c.nextDataFrame(); err != nil {
			return 0, err
		}
	}

	toRead := int64(len(p))
	if toRead > c.frameRem {
		toRead = c.frameRem
	}
	n, err := c.br.Read(p[:toRead])
	if n > 0 {
		for i := 0; i < n; i++ {
			p[i] ^= c.frameMask[c.maskPos&3]
			c.maskPos++
		}
		c.frameRem -= int64(n)
	}
	return n, err
}

func (c *WSConn) nextDataFrame() error {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return err
		}

		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		if payloadLen > maxWSFramePayload {
			return fmt.Errorf("websocket: frame payload %d exceeds limit", payloadLen)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return err
			}
		}

		switch opcode {
		case wsOpBinary, wsOpText, wsOpContinuation:
			c.frameRem = int64(payloadLen)
			c.frameMask = maskKey
			c.maskPos = 0
			if !masked {
				// Zero mask means XOR is a no-op.
				c.frameMask = [4]byte{}
			}
			if c.frameRem == 0 {
				continue
			}
			return nil

		case wsOpPing:
			payload := make([]byte, payloadLen)
			if payloadLen > 0 {
				if _, err := io.ReadFull(c.br, payload); err != nil {
					return err
				}
				if masked {
					for i := range payload {
						payload[i] ^= maskKey[i&3]
					}
				}
			}
			_ = c.writeFrame(wsOpPong, payload)

		case wsOpPong:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, c.br, int64(payloadLen)); err != nil {
					return err
				}
			}

		case wsOpClose:
			if payloadLen > 0 {
				_, _ = io.CopyN(io.Discard, c.br, int64(payloadLen))
			}
			_ = c.writeFrame(wsOpClose, nil)
			return io.EOF

		default:
			return fmt.Errorf("websocket: unsupported opcode 0x%x", opcode)
		}
	}
}

// Write sends p as an unmasked server->client RFC 6455 binary frame.
func (c *WSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.writeFrame(wsOpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closeState {
		return net.ErrClosed
	}

	n := len(payload)
	hdrLen := 2
	switch {
	case n < 126:
	case n <= 65535:
		hdrLen = 4
	default:
		hdrLen = 10
	}

	totalLen := hdrLen + n
	var frame []byte
	var pooled *[]byte
	if totalLen <= wsFramePoolSize {
		pooled = wsFrameBufPool.Get().(*[]byte)
		frame = (*pooled)[:totalLen]
	} else {
		frame = make([]byte, totalLen)
	}
	if pooled != nil {
		defer wsFrameBufPool.Put(pooled)
	}

	frame[0] = 0x80 | opcode // FIN=1
	switch hdrLen {
	case 2:
		frame[1] = byte(n)
	case 4:
		frame[1] = 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(n))
	default:
		frame[1] = 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(n))
	}
	if n > 0 {
		copy(frame[hdrLen:], payload)
	}

	// Single Write call emits header + payload in one TLS record / TCP write.
	_, err := c.conn.Write(frame)
	return err
}

// Close closes the WebSocket connection cleanly.
func (c *WSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		c.closeState = true
		c.writeMu.Unlock()
		err = c.conn.Close()
	})
	return err
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func decodeEarlyData(raw string) ([]byte, bool) {
	// Clients encode early data in URL-safe base64 without padding (or occasionally padded).
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.TrimRight(s, "=")
	s = strings.ReplaceAll(s, "+", "-")
	s = strings.ReplaceAll(s, "/", "_")
	decoded, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(decoded) < 18 || decoded[0] != 0x00 {
		return nil, false
	}
	return decoded, true
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, val := range h.Values(key) {
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}
