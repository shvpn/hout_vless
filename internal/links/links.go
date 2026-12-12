package links

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"hout-vless/internal/config"
)

// Entry represents one ready-to-import vless:// client configuration link.
type Entry struct {
	User      string `json:"user"`
	Label     string `json:"label"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	URI       string `json:"uri"`
}

// Generate creates vless:// share links for all enabled users across enabled HTTP and HTTP+TLS transports.
func Generate(cfg *config.Config, serverAddrOverride, filterUser string) []Entry {
	serverAddr := serverAddrOverride
	if serverAddr == "" {
		serverAddr = cfg.Transports.Host
	}
	if serverAddr == "" {
		serverAddr = "YOUR_SERVER_IP"
	}

	hostHeader := cfg.Transports.Host
	if hostHeader == "" {
		hostHeader = serverAddr
	}

	httpPort := extractPort(cfg.HTTP.Listen, "80")
	httpsPort := extractPort(cfg.HTTPS.Listen, "443")

	var out []Entry
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		if filterUser != "" && u.Name != filterUser {
			continue
		}

		// HTTP+TLS (port 443) links first — recommended for production.
		if cfg.HTTPS.Enabled {
			if cfg.Transports.WSPath != "" {
				out = append(out, buildLink(u, serverAddr, httpsPort, hostHeader, "ws", cfg.Transports.WSPath, true))
			}
			if cfg.Transports.HTTPUpgradePath != "" {
				out = append(out, buildLink(u, serverAddr, httpsPort, hostHeader, "httpupgrade", cfg.Transports.HTTPUpgradePath, true))
			}
			if cfg.Transports.XHTTPPath != "" {
				out = append(out, buildLink(u, serverAddr, httpsPort, hostHeader, "xhttp", cfg.Transports.XHTTPPath, true))
			}
		}

		// Plaintext HTTP (port 80) links — useful behind CDN Flexible/HTTP or restricted networks.
		if cfg.HTTP.Enabled {
			if cfg.Transports.WSPath != "" {
				out = append(out, buildLink(u, serverAddr, httpPort, hostHeader, "ws", cfg.Transports.WSPath, false))
			}
			if cfg.Transports.HTTPUpgradePath != "" {
				out = append(out, buildLink(u, serverAddr, httpPort, hostHeader, "httpupgrade", cfg.Transports.HTTPUpgradePath, false))
			}
			if cfg.Transports.XHTTPPath != "" {
				out = append(out, buildLink(u, serverAddr, httpPort, hostHeader, "xhttp", cfg.Transports.XHTTPPath, false))
			}
		}
	}
	return out
}

func buildLink(u config.UserConfig, serverAddr, port, hostHeader, netType, path string, tlsEnabled bool) Entry {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("type", netType)
	q.Set("host", hostHeader)
	linkPath := path
	if netType == "ws" && !strings.Contains(linkPath, "?") {
		// Enable 0-RTT early data in Sec-WebSocket-Protocol (supported by v2rayN, v2rayNG,
		// Shadowrocket, V2Box, Streisand, Hiddify, Sing-box, Nekoray; ignored safely if unused).
		linkPath += "?ed=2048"
	}
	q.Set("path", linkPath)

	security := "none"
	schemeLabel := "http"
	if tlsEnabled {
		security = "tls"
		schemeLabel = "https"
		q.Set("security", "tls")
		q.Set("sni", hostHeader)
		if netType == "xhttp" {
			q.Set("alpn", "h2,http/1.1")
			q.Set("mode", "auto")
		} else {
			q.Set("alpn", "http/1.1")
		}
	} else {
		q.Set("security", "none")
		if netType == "xhttp" {
			q.Set("mode", "auto")
		}
	}

	label := fmt.Sprintf("%s-%s-%s", u.Name, netType, schemeLabel)
	hostPort := net.JoinHostPort(serverAddr, port)
	uri := fmt.Sprintf("vless://%s@%s?%s#%s",
		u.UUID,
		hostPort,
		q.Encode(),
		url.PathEscape(label),
	)

	return Entry{
		User:      u.Name,
		Label:     label,
		Transport: netType,
		Security:  security,
		URI:       uri,
	}
}

func extractPort(listenAddr, fallback string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return fallback
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fallback
	}
	return port
}
