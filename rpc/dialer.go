// Package rpc implements the unified Vraxter gRPC client over Unix Domain
// Sockets (UDS) and mutual TLS 1.3 strictly using github.com/vraxter/core/pkg/api/v1.
package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// Outgoing gRPC metadata headers carrying the operator's tenant/vertical scope.
const (
	MetadataTenantID   = "x-tenant-id"
	MetadataVerticalID = "x-vertical-id"

	DefaultTenantID        = "default"
	DefaultMaxMsgBytes int = 4 << 20 // 4 MiB, aligned with vraxter-core default frame cap
)

// TransportKind identifies the validated wire transport mode.
type TransportKind string

const (
	TransportUDS     TransportKind = "uds"
	TransportMTLS    TransportKind = "mtls"
	TransportBufconn TransportKind = "bufconn"
)

// Scope identifies the target tenant and vertical for every RPC and outgoing metadata header.
type Scope struct {
	TenantID   string
	VerticalID string
}

// Normalize trims whitespace, applies DefaultTenantID when TenantID is empty,
// and rejects header-injection control characters.
func (s Scope) Normalize() (Scope, error) {
	out := Scope{
		TenantID:   strings.TrimSpace(s.TenantID),
		VerticalID: strings.TrimSpace(s.VerticalID),
	}
	if out.TenantID == "" {
		out.TenantID = DefaultTenantID
	}
	if containsControl(out.TenantID) || containsControl(out.VerticalID) {
		return Scope{}, fmt.Errorf("%w: scope identifiers must not contain control characters", ErrInvalidConfig)
	}
	return out, nil
}

// MTLSConfig configures mutual TLS 1.3 authentication for remote TCP endpoints.
// InsecureSkipVerify is strictly forbidden and MinVersion is pinned to TLS 1.3.
type MTLSConfig struct {
	CACertPath     string
	ClientCertPath string
	ClientKeyPath  string
	ServerName     string

	CAPEM         []byte
	ClientCertPEM []byte
	ClientKeyPEM  []byte

	// TLSConfig optionally supplies a pre-built *tls.Config (validated for TLS 1.3
	// + explicit RootCAs + client certificate + InsecureSkipVerify == false).
	TLSConfig *tls.Config
}

// Config configures a hardened gRPC client connection to vraxterd.
type Config struct {
	Endpoint        string
	Scope           Scope
	MTLS            MTLSConfig
	MaxRecvMsgBytes int
	MaxSendMsgBytes int

	// DialContext optionally overrides dialing for in-process bufconn or custom UDS tests.
	DialContext func(ctx context.Context, addr string) (net.Conn, error)
}

// ParseEndpoint parses and validates the configured transport URI.
// Allowed schemes:
//   - unix:///path/to/vraxter.sock (or unix:///C:/path/vraxter.sock on Windows)
//   - mtls://host:port
//   - bufconn (only when paired with Config.DialContext in tests)
func ParseEndpoint(endpoint string) (TransportKind, string, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", "", fmt.Errorf("%w: endpoint is required", ErrInvalidConfig)
	}
	if raw == "bufconn" {
		return TransportBufconn, "bufconn", nil
	}
	if strings.HasPrefix(raw, "unix://") {
		sockPath := strings.TrimPrefix(raw, "unix://")
		if len(sockPath) >= 3 && sockPath[0] == '/' && sockPath[2] == ':' && isASCIIAlpha(sockPath[1]) {
			sockPath = sockPath[1:]
		}
		if strings.TrimSpace(sockPath) == "" {
			return "", "", fmt.Errorf("%w: unix endpoint requires a socket path", ErrInvalidConfig)
		}
		return TransportUDS, sockPath, nil
	}
	if strings.HasPrefix(raw, "mtls://") {
		addr := strings.TrimSpace(strings.TrimPrefix(raw, "mtls://"))
		if addr == "" || strings.Contains(addr, "/") {
			return "", "", fmt.Errorf("%w: mtls endpoint must be mtls://host:port", ErrInvalidConfig)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
			return "", "", fmt.Errorf("%w: mtls endpoint must specify valid host:port", ErrInvalidConfig)
		}
		return TransportMTLS, addr, nil
	}
	return "", "", fmt.Errorf("%w: unsupported or plaintext endpoint scheme (use unix:// or mtls://)", ErrTransportPolicy)
}

// BuildMTLSConfig constructs and validates a strict mutual TLS 1.3 *tls.Config.
func BuildMTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	if cfg.TLSConfig != nil {
		if cfg.TLSConfig.InsecureSkipVerify {
			return nil, fmt.Errorf("%w: InsecureSkipVerify is forbidden", ErrTransportPolicy)
		}
		if cfg.TLSConfig.MinVersion != 0 && cfg.TLSConfig.MinVersion < tls.VersionTLS13 {
			return nil, fmt.Errorf("%w: TLS version below 1.3 is forbidden", ErrTransportPolicy)
		}
		if cfg.TLSConfig.RootCAs == nil {
			return nil, fmt.Errorf("%w: explicit RootCAs pool is required for mTLS", ErrTransportPolicy)
		}
		if len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetClientCertificate == nil {
			return nil, fmt.Errorf("%w: client X.509 certificate is required for mTLS", ErrTransportPolicy)
		}
		cloned := cfg.TLSConfig.Clone()
		cloned.MinVersion = tls.VersionTLS13
		cloned.InsecureSkipVerify = false
		if cloned.ServerName == "" && cfg.ServerName != "" {
			cloned.ServerName = strings.TrimSpace(cfg.ServerName)
		}
		return cloned, nil
	}

	caPEM, err := loadSecretBytes(cfg.CAPEM, cfg.CACertPath, "CA certificate")
	if err != nil {
		return nil, err
	}
	certPEM, err := loadSecretBytes(cfg.ClientCertPEM, cfg.ClientCertPath, "client certificate")
	if err != nil {
		return nil, err
	}
	keyPEM, err := loadSecretBytes(cfg.ClientKeyPEM, cfg.ClientKeyPath, "client private key")
	if err != nil {
		return nil, err
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid client X.509 keypair", ErrInvalidConfig)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: invalid CA PEM bundle", ErrInvalidConfig)
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		ServerName:         strings.TrimSpace(cfg.ServerName),
		Certificates:       []tls.Certificate{cert},
		RootCAs:            pool,
	}, nil
}

// Dial creates a configured gRPC Client for UDS, mTLS 1.3, or test bufconn transport.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, sanitizeRPCError("Dial", ctx.Err())
	}
	scope, err := cfg.Scope.Normalize()
	if err != nil {
		return nil, err
	}
	kind, target, err := ParseEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}

	maxRecv := cfg.MaxRecvMsgBytes
	if maxRecv <= 0 {
		maxRecv = DefaultMaxMsgBytes
	}
	maxSend := cfg.MaxSendMsgBytes
	if maxSend <= 0 {
		maxSend = DefaultMaxMsgBytes
	}

	dialOpts := []grpc.DialOption{
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(maxRecv),
			grpc.MaxCallSendMsgSize(maxSend),
		),
		grpc.WithChainUnaryInterceptor(scopeUnaryInterceptor(scope)),
		grpc.WithChainStreamInterceptor(scopeStreamInterceptor(scope)),
	}

	var grpcTarget string
	switch kind {
	case TransportUDS:
		grpcTarget = "passthrough:///unix"
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		dialer := cfg.DialContext
		if dialer == nil {
			sock := target
			dialer = func(dctx context.Context, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sock)
			}
		}
		dialOpts = append(dialOpts, grpc.WithContextDialer(dialer))
	case TransportBufconn:
		if cfg.DialContext == nil {
			return nil, fmt.Errorf("%w: bufconn endpoint requires DialContext", ErrInvalidConfig)
		}
		grpcTarget = "passthrough:///bufconn"
		dialOpts = append(dialOpts,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(cfg.DialContext),
		)
	case TransportMTLS:
		tlsCfg, err := BuildMTLSConfig(cfg.MTLS)
		if err != nil {
			return nil, err
		}
		grpcTarget = target
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
		if cfg.DialContext != nil {
			dialOpts = append(dialOpts, grpc.WithContextDialer(cfg.DialContext))
		}
	}

	conn, err := grpc.NewClient(grpcTarget, dialOpts...)
	if err != nil {
		return nil, sanitizeRPCError("Dial", err)
	}
	return NewFromConn(conn, scope, kind, strings.TrimSpace(cfg.Endpoint)), nil
}

func scopeUnaryInterceptor(scope Scope) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return invoker(attachScopeMetadata(ctx, scope), method, req, reply, cc, opts...)
	}
}

func scopeStreamInterceptor(scope Scope) grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		return streamer(attachScopeMetadata(ctx, scope), desc, cc, method, opts...)
	}
}

func attachScopeMetadata(ctx context.Context, scope Scope) context.Context {
	existing, _ := metadata.FromOutgoingContext(ctx)
	var pairs []string
	if len(existing.Get(MetadataTenantID)) == 0 && scope.TenantID != "" {
		pairs = append(pairs, MetadataTenantID, scope.TenantID)
	}
	if len(existing.Get(MetadataVerticalID)) == 0 && scope.VerticalID != "" {
		pairs = append(pairs, MetadataVerticalID, scope.VerticalID)
	}
	if len(pairs) == 0 {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, pairs...)
}

func loadSecretBytes(inline []byte, path string, label string) ([]byte, error) {
	if len(inline) > 0 {
		return inline, nil
	}
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil, fmt.Errorf("%w: %s is required for mTLS", ErrInvalidConfig, label)
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to read %s", ErrInvalidConfig, label)
	}
	return data, nil
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
