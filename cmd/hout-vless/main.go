package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"hout-vless/internal/config"
	"hout-vless/internal/links"
	"hout-vless/internal/server"
)

var (
	version = "0.1.0"
	commit  = "dev"
)

const defaultConfigPath = "/etc/hout-vless/config.json"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "user":
		err = cmdUser(os.Args[2:])
	case "links":
		err = cmdLinks(os.Args[2:])
	case "stats":
		err = cmdStats(os.Args[2:])
	case "reload":
		err = cmdReload(os.Args[2:])
	case "cert":
		err = cmdCert(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("hout-vless %s (%s)\n", version, commit)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`hout-vless - Lightweight VLESS over HTTP & HTTP+TLS server

Usage:
  hout-vless <command> [flags]

Commands:
  serve       Run the VLESS server (HTTP + HTTP+TLS)
  init        Generate a new config.json (and optional self-signed TLS cert)
  user        Manage users in config.json (list, add, remove, enable, disable)
  links       Generate ready-to-import vless:// client links
  stats       Show live uptime, active connections, and per-user traffic
  reload      Trigger hot-reload of a running server via local admin API
  cert        Generate self-signed TLS cert for testing
  version     Print version info`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	logger := newLogger(cfg.LogLevel)
	srv, err := server.New(cfg, logger)
	if err != nil {
		return err
	}

	reloadFn := func() error {
		next, err := config.Load(*cfgPath)
		if err != nil {
			logger.Error("failed to reload config", "path", *cfgPath, "err", err)
			return err
		}
		return srv.Reload(next)
	}
	srv.SetReloadFunc(reloadFn)

	if err := srv.Start(); err != nil {
		return err
	}

	logger.Info("hout-vless ready",
		"version", version,
		"http", cfg.HTTP.Enabled,
		"https", cfg.HTTPS.Enabled,
		"auto_tls", cfg.HTTPS.AutoTLS,
		"ws_path", cfg.Transports.WSPath,
		"httpupgrade_path", cfg.Transports.HTTPUpgradePath,
		"xhttp_path", cfg.Transports.XHTTPPath,
		"users", len(cfg.Users),
	)

	stopCh := watchSignals(func() {
		logger.Info("received SIGHUP, reloading configuration")
		_ = reloadFn()
	})
	sig := <-stopCh
	logger.Info("shutting down", "signal", sig.String())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("o", "config.json", "output path for config.json")
	domain := fs.String("domain", "", "domain name for Host header check, Auto-TLS, and links (e.g. vpn.example.com)")
	autoTLS := fs.Bool("auto-tls", false, "enable automatic Let's Encrypt SSL (ACME HTTP-01 & TLS-ALPN-01)")
	email := fs.String("email", "", "optional email for Let's Encrypt Auto-TLS notices")
	cacheDir := fs.String("cache-dir", "/var/lib/hout-vless/certs", "cache directory for Auto-TLS certificates")
	certFile := fs.String("cert", "", "manual TLS fullchain certificate path")
	keyFile := fs.String("key", "", "manual TLS private key path")
	selfSigned := fs.Bool("self-signed", false, "generate a self-signed TLS certificate next to config.json")
	httpOnly := fs.Bool("http-only", false, "disable HTTPS listener until TLS certs are ready")
	force := fs.Bool("force", false, "overwrite existing config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%q already exists (use -force to overwrite)", *outPath)
		}
	}

	cfg, err := config.DefaultConfig(*domain)
	if err != nil {
		return err
	}
	if *certFile != "" {
		cfg.HTTPS.CertFile = *certFile
	}
	if *keyFile != "" {
		cfg.HTTPS.KeyFile = *keyFile
	}
	if *httpOnly {
		cfg.HTTPS.Enabled = false
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}

	if *autoTLS {
		if *domain == "" {
			return errors.New("-domain is required when -auto-tls is enabled")
		}
		cfg.HTTPS.Enabled = true
		cfg.HTTPS.AutoTLS = true
		cfg.HTTPS.AutoEmail = *email
		cfg.HTTPS.AutoDomains = []string{*domain}
		cfg.HTTPS.AutoCacheDir = *cacheDir
		cfg.HTTPS.CertFile = ""
		cfg.HTTPS.KeyFile = ""
		fmt.Printf("Enabled Let's Encrypt Auto-TLS for %s (cache: %s)\n", *domain, *cacheDir)
	} else if *selfSigned {
		certDir := filepath.Join(filepath.Dir(*outPath), "certs")
		cfg.HTTPS.CertFile = filepath.Join(certDir, "fullchain.pem")
		cfg.HTTPS.KeyFile = filepath.Join(certDir, "privkey.pem")
		cfg.HTTPS.Enabled = true

		hosts := []string{"localhost", "127.0.0.1"}
		if *domain != "" {
			hosts = append(hosts, *domain)
		}
		if err := server.GenerateSelfSigned(cfg.HTTPS.CertFile, cfg.HTTPS.KeyFile, hosts, 365); err != nil {
			return err
		}
		fmt.Printf("Generated self-signed TLS cert:\n  cert: %s\n  key:  %s\n", cfg.HTTPS.CertFile, cfg.HTTPS.KeyFile)
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}

	if err := config.Save(*outPath, cfg); err != nil {
		return err
	}

	fmt.Printf("Created %s\n", *outPath)
	fmt.Printf("Default user UUID: %s\n", cfg.Users[0].UUID)
	return nil
}

func cmdUser(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: hout-vless user <list|add|remove|enable|disable> -c config.json [flags]")
	}
	action := args[0]
	fs := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to config.json")
	name := fs.String("name", "", "user name/remark")
	uuidStr := fs.String("uuid", "", "custom UUID (auto-generated if omitted on add)")
	limitGB := fs.Float64("limit-gb", 0, "optional traffic limit in GB (0 = unlimited)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	switch action {
	case "list":
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tUUID\tENABLED\tLIMIT_GB")
		for _, u := range cfg.Users {
			lim := "unlimited"
			if u.TrafficLimitGB > 0 {
				lim = fmt.Sprintf("%.2f", u.TrafficLimitGB)
			}
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\n", u.Name, u.UUID, u.Enabled, lim)
		}
		return tw.Flush()

	case "add":
		if *name == "" {
			return errors.New("-name is required")
		}
		for _, u := range cfg.Users {
			if u.Name == *name {
				return fmt.Errorf("user %q already exists", *name)
			}
		}
		u := *uuidStr
		if u == "" {
			u, err = config.GenerateUUID()
			if err != nil {
				return err
			}
		} else if _, err := config.ParseUUID(u); err != nil {
			return err
		}
		cfg.Users = append(cfg.Users, config.UserConfig{
			Name:           *name,
			UUID:           u,
			Enabled:        true,
			TrafficLimitGB: *limitGB,
		})
		if err := cfg.Validate(); err != nil {
			return err
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Added user %q (UUID: %s)\n", *name, u)
		fmt.Println("Run 'hout-vless reload' or 'systemctl reload hout-vless' to apply without downtime.")
		return nil

	case "remove":
		if *name == "" && *uuidStr == "" {
			return errors.New("specify -name or -uuid to remove")
		}
		kept := make([]config.UserConfig, 0, len(cfg.Users))
		removed := false
		for _, u := range cfg.Users {
			if (*name != "" && u.Name == *name) || (*uuidStr != "" && strings.EqualFold(u.UUID, *uuidStr)) {
				removed = true
				continue
			}
			kept = append(kept, u)
		}
		if !removed {
			return errors.New("user not found")
		}
		cfg.Users = kept
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Println("Removed user.")
		return nil

	case "enable", "disable":
		if *name == "" && *uuidStr == "" {
			return errors.New("specify -name or -uuid")
		}
		targetState := action == "enable"
		found := false
		for i := range cfg.Users {
			if (*name != "" && cfg.Users[i].Name == *name) || (*uuidStr != "" && strings.EqualFold(cfg.Users[i].UUID, *uuidStr)) {
				cfg.Users[i].Enabled = targetState
				found = true
			}
		}
		if !found {
			return errors.New("user not found")
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("User %sd.\n", action)
		return nil

	default:
		return fmt.Errorf("unknown user action %q", action)
	}
}

func cmdLinks(args []string) error {
	fs := flag.NewFlagSet("links", flag.ContinueOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to config.json")
	hostOverride := fs.String("host", "", "server domain or IP for client URI")
	userFilter := fs.String("user", "", "only show links for this user name")
	asJSON := fs.Bool("json", false, "output links as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	entries := links.Generate(cfg, *hostOverride, *userFilter)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}

	if len(entries) == 0 {
		fmt.Println("No enabled users/transports found.")
		return nil
	}
	for _, e := range entries {
		fmt.Printf("[%s] (%s / security=%s)\n%s\n\n", e.Label, e.Transport, e.Security, e.URI)
	}
	return nil
}

func cmdStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:10085", "local admin API address")
	asJSON := fs.Bool("json", false, "print raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + *addr + "/stats")
	if err != nil {
		return fmt.Errorf("query admin API (%s): %w", *addr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("admin API returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	if *asJSON {
		fmt.Println(string(body))
		return nil
	}

	var st server.StatsResponse
	if err := json.Unmarshal(body, &st); err != nil {
		return err
	}

	fmt.Printf("Uptime: %s | Active Conns: %d | Total Conns: %d\n\n",
		(time.Duration(st.UptimeSeconds) * time.Second).String(),
		st.ActiveConns,
		st.TotalConns,
	)

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "USER\tENABLED\tACTIVE\tTOTAL\tUPLOAD\tDOWNLOAD")
	for _, u := range st.Users {
		fmt.Fprintf(tw, "%s\t%v\t%d\t%d\t%s\t%s\n",
			u.Name, u.Enabled, u.ActiveConns, u.TotalConns, formatBytes(u.BytesUp), formatBytes(u.BytesDown))
	}
	return tw.Flush()
}

func cmdReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:10085", "local admin API address")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post("http://"+*addr+"/reload", "application/json", nil)
	if err != nil {
		return fmt.Errorf("reload request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("reload failed (%s): %s", resp.Status, strings.TrimSpace(string(body)))
	}
	fmt.Println("Server reloaded successfully.")
	return nil
}

func cmdCert(args []string) error {
	if len(args) < 1 || args[0] != "self-signed" {
		return errors.New("usage: hout-vless cert self-signed -cert fullchain.pem -key privkey.pem -hosts example.com,127.0.0.1 [-days 365]")
	}
	fs := flag.NewFlagSet("cert self-signed", flag.ContinueOnError)
	certPath := fs.String("cert", "certs/fullchain.pem", "certificate output path")
	keyPath := fs.String("key", "certs/privkey.pem", "private key output path")
	hosts := fs.String("hosts", "localhost,127.0.0.1", "comma-separated hostnames and IPs")
	days := fs.Int("days", 365, "validity in days")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	if err := server.GenerateSelfSigned(*certPath, *keyPath, strings.Split(*hosts, ","), *days); err != nil {
		return err
	}
	fmt.Printf("Generated self-signed certificate:\n  cert: %s\n  key:  %s\n", *certPath, *keyPath)
	return nil
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
