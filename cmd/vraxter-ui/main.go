// Command vraxter-ui is an optional standalone operator terminal binary for
// local development and live preview of the Vraxter TUI over UDS or mTLS 1.3.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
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
		endpoint   string
		tenant     string
		vertical   string
		caPath     string
		certPath   string
		keyPath    string
		serverName string
		refresh    time.Duration
	)
	fs.StringVar(&endpoint, "endpoint", "unix:///run/vraxter.sock", "vraxterd gRPC endpoint (unix:///... or mtls://host:port)")
	fs.StringVar(&tenant, "tenant", rpc.DefaultTenantID, "Target tenant ID")
	fs.StringVar(&vertical, "vertical", "", "Target vertical ID")
	fs.StringVar(&caPath, "ca", "", "Server CA certificate PEM path (for mtls://)")
	fs.StringVar(&certPath, "cert", "", "Client certificate PEM path (for mtls://)")
	fs.StringVar(&keyPath, "key", "", "Client private key PEM path (for mtls://)")
	fs.StringVar(&serverName, "server-name", "localhost", "TLS server name (for mtls://)")
	fs.DurationVar(&refresh, "refresh", tui.DefaultRefreshInterval, "Health/config refresh interval")

	if err := fs.Parse(args); err != nil {
		return err
	}

	opts := tui.Options{
		Transport: rpc.Config{
			Endpoint: endpoint,
			Scope:    rpc.Scope{TenantID: tenant, VerticalID: vertical},
			MTLS: rpc.MTLSConfig{
				CACertPath:     caPath,
				ClientCertPath: certPath,
				ClientKeyPath:  keyPath,
				ServerName:     serverName,
			},
		},
		RefreshInterval: refresh,
	}
	return tui.Run(ctx, opts)
}
