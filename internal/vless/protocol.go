package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

const (
	Version0 byte = 0x00

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02
	CmdMux byte = 0x03

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x02
	AddrIPv6   byte = 0x03

	MaxUDPPacketSize = 65535
)

var (
	ErrUnsupportedVersion = errors.New("vless: unsupported protocol version")
	ErrUnsupportedCommand = errors.New("vless: unsupported command")
	ErrInvalidAddressType = errors.New("vless: invalid address type")
	ErrPacketTooLarge     = errors.New("vless: udp packet exceeds 65535 bytes")
)

// RequestHeader represents a decoded VLESS v0 client request header.
type RequestHeader struct {
	Version  byte
	UUID     [16]byte
	Command  byte
	Port     uint16
	AddrType byte
	Address  string
}

// TargetAddr returns "host:port" formatted for net.Dial.
func (h *RequestHeader) TargetAddr() string {
	return net.JoinHostPort(h.Address, strconv.Itoa(int(h.Port)))
}

// ReadRequestHeader reads and decodes a VLESS v0 request header from r.
func ReadRequestHeader(r io.Reader) (*RequestHeader, error) {
	// Version (1) + UUID (16) + AddonsLen (1) = 18 bytes
	var fixed [18]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, fmt.Errorf("read vless fixed header: %w", err)
	}

	version := fixed[0]
	if version != Version0 {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, version)
	}

	hdr := &RequestHeader{
		Version: version,
	}
	copy(hdr.UUID[:], fixed[1:17])

	addonsLen := int(fixed[17])
	if addonsLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(addonsLen)); err != nil {
			return nil, fmt.Errorf("skip vless addons (%d bytes): %w", addonsLen, err)
		}
	}

	// Command (1)
	var cmdBuf [1]byte
	if _, err := io.ReadFull(r, cmdBuf[:]); err != nil {
		return nil, fmt.Errorf("read vless command: %w", err)
	}
	hdr.Command = cmdBuf[0]
	if hdr.Command != CmdTCP && hdr.Command != CmdUDP {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, hdr.Command)
	}

	// Port (2, big-endian) + AddrType (1) = 3 bytes
	var targetMeta [3]byte
	if _, err := io.ReadFull(r, targetMeta[:]); err != nil {
		return nil, fmt.Errorf("read vless port/addrtype: %w", err)
	}
	hdr.Port = binary.BigEndian.Uint16(targetMeta[0:2])
	hdr.AddrType = targetMeta[2]

	switch hdr.AddrType {
	case AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, fmt.Errorf("read vless ipv4: %w", err)
		}
		hdr.Address = net.IP(ip[:]).String()
	case AddrDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("read vless domain len: %w", err)
		}
		domainLen := int(lenBuf[0])
		if domainLen == 0 {
			return nil, errors.New("vless: empty domain name")
		}
		domain := make([]byte, domainLen)
		if _, err := io.ReadFull(r, domain); err != nil {
			return nil, fmt.Errorf("read vless domain: %w", err)
		}
		hdr.Address = string(domain)
	case AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, fmt.Errorf("read vless ipv6: %w", err)
		}
		hdr.Address = net.IP(ip[:]).String()
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidAddressType, hdr.AddrType)
	}

	return hdr, nil
}

// EncodeRequestHeader serializes a VLESS v0 request header (used by tests & clients).
func EncodeRequestHeader(uuid [16]byte, cmd byte, addr string, port uint16) ([]byte, error) {
	if cmd != CmdTCP && cmd != CmdUDP {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, cmd)
	}
	buf := make([]byte, 0, 64)
	buf = append(buf, Version0)
	buf = append(buf, uuid[:]...)
	buf = append(buf, 0x00) // addons len = 0
	buf = append(buf, cmd)
	buf = binary.BigEndian.AppendUint16(buf, port)

	if ip := net.ParseIP(addr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf = append(buf, AddrIPv4)
			buf = append(buf, v4...)
		} else {
			buf = append(buf, AddrIPv6)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(addr) == 0 || len(addr) > 255 {
			return nil, fmt.Errorf("vless: invalid domain length %d", len(addr))
		}
		buf = append(buf, AddrDomain, byte(len(addr)))
		buf = append(buf, addr...)
	}
	return buf, nil
}

// ResponseWriter prepends the 2-byte VLESS response header [version, 0x00]
// coalesced with the first payload write to save a round-trip / frame.
type ResponseWriter struct {
	w          io.Writer
	version    byte
	mu         sync.Mutex
	headerSent bool
}

// NewResponseWriter wraps w to prepend the VLESS response header on first write.
func NewResponseWriter(w io.Writer, version byte) *ResponseWriter {
	return &ResponseWriter{
		w:       w,
		version: version,
	}
}

func (rw *ResponseWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	if !rw.headerSent {
		combined := make([]byte, 2+len(p))
		combined[0] = rw.version
		combined[1] = 0x00 // addons length = 0
		copy(combined[2:], p)
		n, err := rw.w.Write(combined)
		if err != nil {
			if n <= 2 {
				return 0, err
			}
			rw.headerSent = true
			return n - 2, err
		}
		rw.headerSent = true
		return len(p), nil
	}
	return rw.w.Write(p)
}

// EnsureHeaderSent writes the 2-byte VLESS response header if no payload has been written yet.
func (rw *ResponseWriter) EnsureHeaderSent() error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.headerSent {
		return nil
	}
	_, err := rw.w.Write([]byte{rw.version, 0x00})
	if err == nil {
		rw.headerSent = true
	}
	return err
}

// ReadUDPPacket reads one length-prefixed VLESS UDP datagram into buf.
func ReadUDPPacket(r io.Reader, buf []byte) (int, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen > len(buf) {
		return 0, fmt.Errorf("vless udp packet length %d exceeds buffer %d", pktLen, len(buf))
	}
	if pktLen == 0 {
		return 0, nil
	}
	if _, err := io.ReadFull(r, buf[:pktLen]); err != nil {
		return 0, err
	}
	return pktLen, nil
}

// WriteUDPPacket writes one length-prefixed VLESS UDP datagram.
func WriteUDPPacket(w io.Writer, payload []byte) error {
	if len(payload) > MaxUDPPacketSize {
		return ErrPacketTooLarge
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}
