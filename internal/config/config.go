package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// Config is the root configuration for hout-vless.
type Config struct {
	LogLevel    string          `json:"log_level"`
	AdminListen string          `json:"admin_listen,omitempty"` // e.g. "127.0.0.1:10085" for local stats API
	HTTP        HTTPConfig      `json:"http"`
	HTTPS       HTTPSConfig     `json:"https"`
	Transports  TransportConfig `json:"transports"`
	Decoy       DecoyConfig     `json:"decoy"`
	Users       []UserConfig    `json:"users"`
}

// HTTPConfig configures the plaintext HTTP listener (typically port 80).
type HTTPConfig struct {
	Enabled     bool   `json:"enabled"`
	Listen      string `json:"listen"`
	ACMEWebroot string `json:"acme_webroot,omitempty"` // optional directory for /.well-known/acme-challenge/
}

// HTTPSConfig configures the HTTP+TLS listener (typically port 443).
type HTTPSConfig struct {
	Enabled      bool     `json:"enabled"`
	Listen       string   `json:"listen"`
	AutoTLS      bool     `json:"auto_tls,omitempty"`           // Automatically obtain & renew Let's Encrypt certs via ACME
	AutoEmail    string   `json:"auto_tls_email,omitempty"`     // Optional ACME account email for expiry notices
	AutoDomains  []string `json:"auto_tls_domains,omitempty"`   // Domains to sign (defaults to transports.host if empty)
	AutoCacheDir string   `json:"auto_tls_cache_dir,omitempty"` // Directory to persist ACME certs (default: /var/lib/hout-vless/certs)
	CertFile     string   `json:"cert_file,omitempty"`          // Manual cert path (used when auto_tls is false)
	KeyFile      string   `json:"key_file,omitempty"`           // Manual key path (used when auto_tls is false)
}

// TransportConfig configures the VLESS over HTTP/HTTP+TLS transport paths and host check.
type TransportConfig struct {
	Host            string `json:"host,omitempty"` // Optional Host/SNI domain check (empty allows any host)
	WSPath          string `json:"ws_path"`        // WebSocket path (e.g. "/ws")
	HTTPUpgradePath string `json:"httpupgrade_path"`
	XHTTPPath       string `json:"xhttp_path"` // XHTTP/SplitHTTP base path (e.g. "/xhttp")
	AllowUDP        bool   `json:"allow_udp"`
	DialTimeoutSec  int    `json:"dial_timeout_sec"`
	IdleTimeoutSec  int    `json:"idle_timeout_sec"`
}

// DecoyConfig configures camouflage behavior for non-VLESS HTTP/HTTPS requests.
type DecoyConfig struct {
	Mode      string `json:"mode"`                 // "static" (default) or "proxy"
	ProxyURL  string `json:"proxy_url,omitempty"`  // Used when mode == "proxy"
	StaticDir string `json:"static_dir,omitempty"` // Optional folder to serve when mode == "static"
	Title     string `json:"title,omitempty"`      // Title for built-in minimal HTML page
}

// UserConfig defines a VLESS client credential.
type UserConfig struct {
	Name           string  `json:"name"`
	UUID           string  `json:"uuid"`
	Enabled        bool    `json:"enabled"`
	TrafficLimitGB float64 `json:"traffic_limit_gb,omitempty"` // 0 means unlimited
}

// DefaultConfig creates a sensible default configuration with one generated user.
func DefaultConfig(domain string) (*Config, error) {
	u, err := GenerateUUID()
	if err != nil {
		return nil, err
	}
	return &Config{
		LogLevel:    "info",
		AdminListen: "127.0.0.1:10085",
		HTTP: HTTPConfig{
			Enabled:     true,
			Listen:      ":80",
			ACMEWebroot: "/var/www/acme",
		},
		HTTPS: HTTPSConfig{
			Enabled:  true,
			Listen:   ":443",
			CertFile: "/etc/hout-vless/certs/fullchain.pem",
			KeyFile:  "/etc/hout-vless/certs/privkey.pem",
		},
		Transports: TransportConfig{
			Host:            domain,
			WSPath:          "/ws",
			HTTPUpgradePath: "/upgrade",
			XHTTPPath:       "/xhttp",
			AllowUDP:        true,
			DialTimeoutSec:  10,
			IdleTimeoutSec:  300,
		},
		Decoy: DecoyConfig{
			Mode:  "static",
			Title: "Welcome",
		},
		Users: []UserConfig{
			{
				Name:    "default",
				UUID:    u,
				Enabled: true,
			},
		},
	}, nil
}

// Load reads, normalizes, and validates a JSON config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &cfg, nil
}

// Save writes the config as indented JSON atomically.
func Save(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// ApplyDefaults fills missing optional values with safe defaults.
func (c *Config) ApplyDefaults() {
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.HTTP.Enabled && c.HTTP.Listen == "" {
		c.HTTP.Listen = ":80"
	}
	if c.HTTPS.Enabled && c.HTTPS.Listen == "" {
		c.HTTPS.Listen = ":443"
	}
	if c.HTTPS.AutoTLS {
		if c.HTTPS.AutoCacheDir == "" {
			c.HTTPS.AutoCacheDir = "/var/lib/hout-vless/certs"
		}
		for i := range c.HTTPS.AutoDomains {
			c.HTTPS.AutoDomains[i] = strings.ToLower(strings.TrimSpace(c.HTTPS.AutoDomains[i]))
		}
	}
	if c.Transports.DialTimeoutSec <= 0 {
		c.Transports.DialTimeoutSec = 10
	}
	if c.Transports.IdleTimeoutSec <= 0 {
		c.Transports.IdleTimeoutSec = 300
	}
	c.Transports.WSPath = normalizePath(c.Transports.WSPath)
	c.Transports.HTTPUpgradePath = normalizePath(c.Transports.HTTPUpgradePath)
	c.Transports.XHTTPPath = normalizePath(c.Transports.XHTTPPath)
	c.Transports.Host = strings.ToLower(strings.TrimSpace(c.Transports.Host))
	if c.Decoy.Mode == "" {
		c.Decoy.Mode = "static"
	}
	if c.Decoy.Title == "" {
		c.Decoy.Title = "Welcome"
	}
}

// Validate checks that configuration values are consistent and usable.
func (c *Config) Validate() error {
	if !c.HTTP.Enabled && !c.HTTPS.Enabled {
		return errors.New("at least one of http.enabled or https.enabled must be true")
	}
	if c.HTTPS.Enabled {
		if c.HTTPS.AutoTLS {
			domains := c.EffectiveAutoTLSDomains()
			if len(domains) == 0 {
				return errors.New("https.auto_tls requires at least one domain in https.auto_tls_domains or transports.host")
			}
			for _, d := range domains {
				if net.ParseIP(d) != nil {
					return fmt.Errorf("https.auto_tls domain %q must be a DNS hostname, not an IP address", d)
				}
			}
		} else if c.HTTPS.CertFile == "" || c.HTTPS.KeyFile == "" {
			return errors.New("https.cert_file and https.key_file are required when https is enabled and auto_tls is false")
		}
	}
	if c.Transports.WSPath == "" && c.Transports.HTTPUpgradePath == "" && c.Transports.XHTTPPath == "" {
		return errors.New("at least one transport path (ws_path, httpupgrade_path, xhttp_path) must be configured")
	}
	if c.Decoy.Mode != "static" && c.Decoy.Mode != "proxy" {
		return fmt.Errorf("decoy.mode must be 'static' or 'proxy', got %q", c.Decoy.Mode)
	}
	if c.Decoy.Mode == "proxy" && c.Decoy.ProxyURL == "" {
		return errors.New("decoy.proxy_url is required when decoy.mode is 'proxy'")
	}
	seenUUIDs := make(map[[16]byte]string, len(c.Users))
	for i, u := range c.Users {
		parsed, err := ParseUUID(u.UUID)
		if err != nil {
			return fmt.Errorf("users[%d] (%q): %w", i, u.Name, err)
		}
		if prev, exists := seenUUIDs[parsed]; exists {
			return fmt.Errorf("duplicate UUID for users %q and %q", prev, u.Name)
		}
		seenUUIDs[parsed] = u.Name
		if u.TrafficLimitGB < 0 {
			return fmt.Errorf("users[%d] (%q): traffic_limit_gb cannot be negative", i, u.Name)
		}
	}
	return nil
}

// ParseUUID parses a canonical 36-char or compact 32-char UUID string into 16 raw bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, fmt.Errorf("invalid UUID %q: expected 32 hex chars", s)
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid UUID %q: %w", s, err)
	}
	copy(out[:], b)
	return out, nil
}

// FormatUUID formats 16 raw bytes into canonical lowercase hyphenated UUID string.
func FormatUUID(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// GenerateUUID generates a cryptographically random RFC 4122 UUIDv4.
func GenerateUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return FormatUUID(b), nil
}

// EffectiveAutoTLSDomains returns the deduplicated list of domains for ACME Auto-TLS.
func (c *Config) EffectiveAutoTLSDomains() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	for _, d := range c.HTTPS.AutoDomains {
		add(d)
	}
	if len(out) == 0 && c.Transports.Host != "" {
		add(c.Transports.Host)
	}
	return out
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}
