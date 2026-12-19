// Package web implements the Vraxter Operations Console BFF and embedded offline SPA.
//
// Security invariant: this package communicates with Vraxter exclusively over
// gRPC (UDS / mTLS 1.3). It NEVER accesses SQLite, config.yaml, or key files
// directly on disk.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/theme"
)

//go:embed assets/index.html assets/app.css assets/app.js
var consoleAssets embed.FS

const (
	sessionCookieName = "vx_session"
	csrfHeaderName    = "X-CSRF-Token"
	defaultSessionTTL = 15 * time.Minute
	maxBodyBytes      = 1 << 20
)

// Config configures the hardened gRPC-only Vraxter Operations Console BFF.
type Config struct {
	TenantID           string
	VerticalID         string
	BootstrapToken     string
	SessionTTL         time.Duration
	SecureCookies      bool
	RPCTimeout         time.Duration
	Now                func() time.Time
	HubRegistryURL        string
	HubRootPubKeyHex      string
	HubAuthorPubKeyHex    string
	HubRootCAPEM          []byte
	TrustedAuditPubKeyHex string
	OIDC                  OIDCConfig

	// Optional pure-in-memory crypto/proposal hooks injected by vraxter CLI.
	VerifyEvidence        func(bundleJSON []byte, trustedPubKey []byte) error
	PrepareConfigProposal func(baseConfigJSON, nextConfigJSON []byte, author, reason string) ([]byte, error)
}

type webSession struct {
	ID           string
	Operator     string
	Role         string
	CSRFToken    string
	ExpiresAt    time.Time
	LastRevCheck time.Time
	Revoked      bool
}

// BFF serves the Vraxter Operations Console exclusively over gRPC with
// role-scoped sessions, CSRF + HttpOnly/SameSite cookies, TTL, revocation,
// and real-time Server-Sent Events telemetry streaming.
type BFF struct {
	cfg        Config
	token      string
	now        func() time.Time
	rpcTimeout time.Duration
	tokensCSS  []byte
	oidc       *oidcVerifier

	configCli   vraxterv1.ConfigServiceClient
	auditCli    vraxterv1.AuditServiceClient
	approvCli   vraxterv1.ApprovalServiceClient
	objCli      vraxterv1.ObjectiveServiceClient
	adminCli    vraxterv1.AdminServiceClient
	skillCli    vraxterv1.SkillServiceClient
	sessionCli  vraxterv1.SessionServiceClient
	topoCli     vraxterv1.TopologyServiceClient
	playbookCli vraxterv1.PlaybookServiceClient
	eventCli    vraxterv1.EventServiceClient

	mu       sync.RWMutex
	sessions map[string]*webSession
	revoked  map[string]time.Time
	mux      *http.ServeMux
}

// NewBFF constructs a strictly gRPC-only Operations Console BFF bound to conn.
func NewBFF(conn *grpc.ClientConn, cfg Config) (*BFF, error) {
	if conn == nil {
		return nil, errors.New("gRPC client connection is required")
	}
	tok := strings.TrimSpace(cfg.BootstrapToken)
	if tok == "" {
		tok = randomHex(32)
	}
	if cfg.SessionTTL <= 0 { cfg.SessionTTL = defaultSessionTTL }
	if cfg.RPCTimeout <= 0 { cfg.RPCTimeout = 15 * time.Second }
	if strings.TrimSpace(cfg.TenantID) == "" { cfg.TenantID = "default" }
	nowFn := cfg.Now
	if nowFn == nil { nowFn = time.Now }

	b := &BFF{
		cfg:         cfg,
		token:       tok,
		now:         nowFn,
		rpcTimeout:  cfg.RPCTimeout,
		tokensCSS:   []byte(theme.ExportCSSVars()),
		oidc:        newOIDCVerifier(cfg.OIDC, nowFn),
		configCli:   vraxterv1.NewConfigServiceClient(conn),
		auditCli:    vraxterv1.NewAuditServiceClient(conn),
		approvCli:   vraxterv1.NewApprovalServiceClient(conn),
		objCli:      vraxterv1.NewObjectiveServiceClient(conn),
		adminCli:    vraxterv1.NewAdminServiceClient(conn),
		skillCli:    vraxterv1.NewSkillServiceClient(conn),
		sessionCli:  vraxterv1.NewSessionServiceClient(conn),
		topoCli:     vraxterv1.NewTopologyServiceClient(conn),
		playbookCli: vraxterv1.NewPlaybookServiceClient(conn),
		eventCli:    vraxterv1.NewEventServiceClient(conn),
		sessions:    make(map[string]*webSession),
		revoked:     make(map[string]time.Time),
		mux:         http.NewServeMux(),
	}
	b.registerRoutes()
	return b, nil
}

// BootstrapToken returns the session login token for operator handoff.
func (b *BFF) BootstrapToken() string { return b.token }

// ServeHTTP enforces strict security headers (zero unsafe-inline) on every response.
func (b *BFF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
	b.mux.ServeHTTP(w, r)
}

// RevokeSession immediately revokes an active BFF session ID.
func (b *BFF) RevokeSession(sessionID string) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return
	}
	now := b.now().UTC()
	b.mu.Lock()
	exp := now.Add(b.cfg.SessionTTL)
	if s, ok := b.sessions[id]; ok {
		s.Revoked = true
		if s.ExpiresAt.After(exp) {
			exp = s.ExpiresAt
		}
		delete(b.sessions, id)
	}
	b.revoked[id] = exp
	b.mu.Unlock()
}

// RevokePrincipal immediately revokes all active BFF sessions belonging to op (case-insensitive).
func (b *BFF) RevokePrincipal(operator string) int {
	target := strings.TrimSpace(operator)
	if target == "" {
		return 0
	}
	now := b.now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for id, s := range b.sessions {
		if strings.EqualFold(s.Operator, target) {
			s.Revoked = true
			exp := s.ExpiresAt
			if exp.Before(now) {
				exp = now.Add(b.cfg.SessionTTL)
			}
			b.revoked[id] = exp
			delete(b.sessions, id)
			n++
		}
	}
	return n
}

func (b *BFF) registerRoutes() {
	b.mux.HandleFunc("/", b.handleDashboard)
	b.mux.HandleFunc("/assets/tokens.css", b.handleTokensCSS)
	b.mux.HandleFunc("/assets/app.css", b.handleEmbeddedAsset("assets/app.css", "text/css; charset=utf-8"))
	b.mux.HandleFunc("/assets/app.js", b.handleEmbeddedAsset("assets/app.js", "application/javascript; charset=utf-8"))

	b.mux.HandleFunc("/api/auth/providers", b.handleAuthProviders)
	b.mux.HandleFunc("/api/auth/login", b.handleLogin)
	b.mux.HandleFunc("/api/auth/oidc/start", b.handleOIDCStart)
	b.mux.HandleFunc("/api/auth/oidc/callback", b.handleOIDCCallback)
	b.mux.HandleFunc("/api/auth/oidc/exchange", b.handleOIDCExchange)
	b.mux.HandleFunc("/api/auth/me", b.requireAuth(false, permRead, b.handleMe))
	b.mux.HandleFunc("/api/auth/logout", b.requireAuth(true, permRead, b.handleLogout))
	b.mux.HandleFunc("/api/events/stream", b.requireAuth(false, permRead, b.handleTelemetrySSE))

	// Operations, Objectives & Approvals
	b.mux.HandleFunc("/api/operations/objectives", b.requireAuth(false, permRead, b.handleListObjectives))
	b.mux.HandleFunc("/api/operations/objectives/get", b.requireAuth(false, permRead, b.handleGetObjective))
	b.mux.HandleFunc("/api/operations/objectives/create", b.requireAuth(true, permOperate, b.handleCreateObjective))
	b.mux.HandleFunc("/api/operations/objectives/resume", b.requireAuth(true, permOperate, b.handleResumeObjective))
	b.mux.HandleFunc("/api/operations/objectives/abort", b.requireAuth(true, permOperate, b.handleAbortObjective))
	b.mux.HandleFunc("/api/operations/approvals", b.requireAuth(false, permRead, b.handleListApprovals))
	b.mux.HandleFunc("/api/operations/approvals/resolve", b.requireAuth(true, permOperate, b.handleResolveApproval))

	// Intelligence Workspace
	b.mux.HandleFunc("/api/intelligence/sessions", b.requireAuth(false, permRead, b.handleListSessions))
	b.mux.HandleFunc("/api/intelligence/sessions/get", b.requireAuth(false, permRead, b.handleGetSession))
	b.mux.HandleFunc("/api/intelligence/sessions/create", b.requireAuth(true, permOperate, b.handleCreateSession))
	b.mux.HandleFunc("/api/intelligence/converse", b.requireAuth(true, permOperate, b.handleConverse))
	b.mux.HandleFunc("/api/intelligence/resolve-plan", b.requireAuth(true, permOperate, b.handleResolvePlan))
	b.mux.HandleFunc("/api/intelligence/playbooks", b.requireAuth(false, permRead, b.handleSearchPlaybooks))

	// Capabilities, Skills & Vraxter Hub
	b.mux.HandleFunc("/api/capabilities", b.requireAuth(false, permRead, b.handleListCapabilities))
	b.mux.HandleFunc("/api/skills", b.requireAuth(false, permRead, b.handleListSkills))
	b.mux.HandleFunc("/api/skills/inspect", b.requireAuth(false, permRead, b.handleInspectSkill))
	b.mux.HandleFunc("/api/skills/execute", b.requireAuth(true, permOperate, b.handleExecuteSkill))
	b.mux.HandleFunc("/api/hub/skills", b.requireAuth(false, permRead, b.handleHubSearch))
	b.mux.HandleFunc("/api/hub/install", b.requireAuth(true, permCrypto, b.handleHubInstall))

	// Infrastructure, Evidence & Audit
	b.mux.HandleFunc("/api/health", b.requireAuth(false, permRead, b.handleHealth))
	b.mux.HandleFunc("/api/config", b.requireAuth(false, permRead, b.handleGetConfig))
	b.mux.HandleFunc("/api/topology/blast", b.requireAuth(false, permRead, b.handleBlastRadius))
	b.mux.HandleFunc("/api/audit/verify", b.requireAuth(false, permRead, b.handleAuditVerify))
	b.mux.HandleFunc("/api/audit/query", b.requireAuth(false, permRead, b.handleAuditQuery))
	b.mux.HandleFunc("/api/evidence/export", b.requireAuth(false, permRead, b.handleExportEvidence))
	b.mux.HandleFunc("/api/evidence/verify", b.requireAuth(true, permRead, b.handleVerifyEvidence))

	// Governance & Administration
	b.mux.HandleFunc("/api/admin/revocations", b.requireAuth(false, permRead, b.handleListRevocations))
	b.mux.HandleFunc("/api/admin/revoke", b.requireAuth(true, permIdentity, b.handleRevoke))
	b.mux.HandleFunc("/api/admin/rbac/prepare-proposal", b.requireAuth(true, permIdentity, b.handlePrepareRBACProposal))
	b.mux.HandleFunc("/api/admin/config/history", b.requireAuth(false, permRead, b.handleConfigHistory))
	b.mux.HandleFunc("/api/admin/config/diff", b.requireAuth(false, permRead, b.handleConfigDiff))
	b.mux.HandleFunc("/api/admin/config/rollback", b.requireAuth(true, permPolicy, b.handleConfigRollback))
	b.mux.HandleFunc("/api/admin/config/apply-proposal", b.requireAuth(true, permPolicy, b.handleApplySignedProposal))
}

func (b *BFF) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" { http.NotFound(w, r); return }
	raw, err := consoleAssets.ReadFile("assets/index.html")
	if err != nil { http.Error(w, "console UI unavailable", http.StatusInternalServerError); return }
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(raw)
}

func (b *BFF) handleTokensCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { writeJSONError(w, http.StatusMethodNotAllowed, "GET required"); return }
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(b.tokensCSS)
}

func (b *BFF) handleEmbeddedAsset(path, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet { writeJSONError(w, http.StatusMethodNotAllowed, "GET required"); return }
		raw, err := consoleAssets.ReadFile(path)
		if err != nil { http.NotFound(w, r); return }
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(raw)
	}
}

type principalCtxKey struct{}

func (b *BFF) rpcCtx(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(r.Context(), b.rpcTimeout)
	return b.attachActAsMD(ctx), cancel
}

func (b *BFF) streamRPCCtx(r *http.Request) context.Context {
	return b.attachActAsMD(r.Context())
}

func (b *BFF) attachActAsMD(ctx context.Context) context.Context {
	if op, ok := ctx.Value(principalCtxKey{}).(string); ok && strings.TrimSpace(op) != "" {
		exp := b.now().UTC().Add(30 * time.Second).Format(time.RFC3339)
		ctx = metadata.AppendToOutgoingContext(ctx, "x-vraxter-act-as", strings.TrimSpace(op), "x-vraxter-act-as-exp", exp)
	}
	return ctx
}

func decodeLimitedJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
	return dec.Decode(dst)
}

func writeProtoOrErr(w http.ResponseWriter, msg proto.Message, err error) {
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	raw, mErr := (protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: false}).Marshal(msg)
	if mErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal error")
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func writeRawJSON(w http.ResponseWriter, code int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if len(raw) == 0 {
		raw = []byte("null")
	}
	_, _ = w.Write(raw)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	raw, _ := json.Marshal(v)
	writeRawJSON(w, code, raw)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func constantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
