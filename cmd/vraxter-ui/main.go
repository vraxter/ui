// Command vraxter-ui is an optional standalone operator workstation binary for
// local development and live preview of the Vraxter TUI over UDS or mTLS 1.3.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/tui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := execute(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vraxter-ui error: %v\n", err)
		os.Exit(1)
	}
}

func execute(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("vraxter-ui", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		addr       string
		uds        string
		endpoint   string
		tenant     string
		vertical   string
		operator   string
		caPath     string
		certPath   string
		keyPath    string
		serverName string
		refresh    time.Duration
	)
	fs.StringVar(&addr, "addr", envOrDefault("VRAXTER_ADDR", ""), "vraxterd address (unix:///..., socket path, or host:port / mtls://host:port)")
	fs.StringVar(&uds, "uds", "", "alias for --addr (local UDS socket path)")
	fs.StringVar(&endpoint, "endpoint", "", "alias for --addr (unix:///... or mtls://host:port)")
	fs.StringVar(&tenant, "tenant", envOrDefault("VRAXTER_TENANT", rpc.DefaultTenantID), "Target tenant ID")
	fs.StringVar(&vertical, "vertical", envOrDefault("VRAXTER_VERTICAL", ""), "Target vertical ID")
	fs.StringVar(&operator, "operator", envOrDefault("VRAXTER_OPERATOR", ""), "Operator display name for the Hero card")
	fs.StringVar(&caPath, "ca", envOrDefault("VRAXTER_CA", ""), "Server CA certificate PEM path (for mTLS 1.3)")
	fs.StringVar(&certPath, "cert", envOrDefault("VRAXTER_CERT", ""), "Client certificate PEM path (for mTLS 1.3)")
	fs.StringVar(&keyPath, "key", envOrDefault("VRAXTER_KEY", ""), "Client private key PEM path (for mTLS 1.3)")
	fs.StringVar(&serverName, "server-name", envOrDefault("VRAXTER_SERVER_NAME", "localhost"), "TLS server name (for mTLS 1.3)")
	fs.DurationVar(&refresh, "refresh", tui.DefaultRefreshInterval, "Health/config refresh interval")

	if err := fs.Parse(args); err != nil {
		return err
	}

	rawAddr := strings.TrimSpace(addr)
	if rawAddr == "" {
		rawAddr = strings.TrimSpace(uds)
	}
	if rawAddr == "" {
		rawAddr = strings.TrimSpace(endpoint)
	}
	if rawAddr == "" {
		rawAddr = defaultLocalEndpoint()
	}
	resolvedEndpoint := normalizeAddr(rawAddr, caPath != "" || certPath != "" || keyPath != "")

	opts := tui.Options{
		Transport: rpc.Config{
			Endpoint: resolvedEndpoint,
			Scope:    rpc.Scope{TenantID: tenant, VerticalID: vertical},
			MTLS: rpc.MTLSConfig{
				CACertPath:     caPath,
				ClientCertPath: certPath,
				ClientKeyPath:  keyPath,
				ServerName:     serverName,
			},
		},
		OperatorName:    operator,
		RefreshInterval: refresh,
	}
	return tui.Run(ctx, opts)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func defaultLocalEndpoint() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidate := filepath.Join(home, ".vraxter", "vraxterd.sock")
		if _, statErr := os.Stat(candidate); statErr == nil {
			return normalizeAddr(candidate, false)
		}
	}
	return "unix:///run/vraxter.sock"
}

func normalizeAddr(raw string, hasMTLS bool) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "unix://") || strings.HasPrefix(trimmed, "mtls://") || trimmed == "bufconn" {
		return trimmed
	}
	// Local filesystem socket path (Windows drive path, relative/absolute slash or .sock)
	isPath := strings.ContainsAny(trimmed, `/\`) || strings.HasSuffix(strings.ToLower(trimmed), ".sock")
	if isPath && !hasMTLS {
		slashed := strings.ReplaceAll(filepath.ToSlash(trimmed), `\`, "/")
		if !strings.HasPrefix(slashed, "/") {
			slashed = "/" + slashed
		}
		return "unix://" + slashed
	}
	return "mtls://" + trimmed
}
