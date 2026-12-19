package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	hubclient "github.com/vraxter/hub/client"
)

func TestBFF_StaticGuardrail_ZeroDirectDiskAccess(t *testing.T) {
	fset := token.NewFileSet()
	forbidden := []string{`"os"`, `"database/sql"`, `"github.com/vraxter/core/pkg/config"`, `"io/ioutil"`}
	files := []string{"bff.go", "rbac.go", "auth_oidc.go", "handlers_rbac.go", "handlers_ops.go", "handlers_audit.go", "handlers_intel.go", "handlers_hub.go", "handlers_sse.go"}
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range f.Imports {
			for _, bad := range forbidden {
				if imp.Path.Value == bad {
					t.Fatalf("SECURITY VIOLATION in %s: forbidden import %s", file, bad)
				}
			}
		}
	}
}

type fakeConsoleKernel struct {
	vraxterv1.UnimplementedConfigServiceServer
	vraxterv1.UnimplementedAuditServiceServer
	vraxterv1.UnimplementedApprovalServiceServer
	vraxterv1.UnimplementedObjectiveServiceServer
	vraxterv1.UnimplementedAdminServiceServer
	vraxterv1.UnimplementedSkillServiceServer
	vraxterv1.UnimplementedSessionServiceServer
	vraxterv1.UnimplementedTopologyServiceServer
	vraxterv1.UnimplementedPlaybookServiceServer
	vraxterv1.UnimplementedEventServiceServer

	configJSON    []byte
	evidenceJSON  []byte
	revokedSubjs  []string
	forceRPCErr   error
}

func (f *fakeConsoleKernel) GetHealth(_ context.Context, req *vraxterv1.GetHealthRequest) (*vraxterv1.GetHealthResponse, error) {
	return &vraxterv1.GetHealthResponse{Status: &vraxterv1.HealthStatus{Running: true, TenantId: req.GetTenantId(), VerticalId: req.GetVerticalId(), AirgapMode: true, AuditValid: true, AuditEntries: 7, CognitiveCircuit: "closed"}}, nil
}
func (f *fakeConsoleKernel) GetConfig(_ context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	return &vraxterv1.GetConfigResponse{TenantId: req.GetTenantId(), VerticalId: req.GetVerticalId(), AirgapMode: true, ConfigJson: f.configJSON}, nil
}
func (f *fakeConsoleKernel) VerifyChain(_ context.Context, _ *vraxterv1.VerifyChainRequest) (*vraxterv1.VerifyChainResponse, error) {
	return &vraxterv1.VerifyChainResponse{Valid: true, EntriesChecked: 7, LastSeq: 7, LastHash: "deadbeef", DualSinkConsistent: true}, nil
}
func (f *fakeConsoleKernel) QueryAudit(_ context.Context, _ *vraxterv1.QueryAuditRequest) (*vraxterv1.QueryAuditResponse, error) {
	return &vraxterv1.QueryAuditResponse{Entries: []*vraxterv1.AuditEntry{{Seq: 1, Kind: "daemon_started", PrincipalId: "kernel", Summary: "ok"}}}, nil
}
func (f *fakeConsoleKernel) ListPending(_ context.Context, _ *vraxterv1.ListPendingRequest) (*vraxterv1.ListPendingResponse, error) {
	return &vraxterv1.ListPendingResponse{Tickets: []*vraxterv1.ApprovalTicket{{ApprovalId: "apr-1", Nonce: "n-1", State: "pending"}}}, nil
}
func (f *fakeConsoleKernel) ResolveApproval(_ context.Context, req *vraxterv1.ResolveApprovalRequest) (*vraxterv1.ResolveApprovalResponse, error) {
	return &vraxterv1.ResolveApprovalResponse{Ticket: &vraxterv1.ApprovalTicket{ApprovalId: req.GetApprovalId(), State: req.GetDecision()}}, nil
}
func (f *fakeConsoleKernel) ListObjectives(_ context.Context, _ *vraxterv1.ListObjectivesRequest) (*vraxterv1.ListObjectivesResponse, error) {
	return &vraxterv1.ListObjectivesResponse{ObjectivesJson: []byte(`[{"objective_id":"obj-1","title":"Audit","status":"completed","active_plan_version":1}]`)}, nil
}
func (f *fakeConsoleKernel) GetObjective(_ context.Context, req *vraxterv1.GetObjectiveRequest) (*vraxterv1.GetObjectiveResponse, error) {
	return &vraxterv1.GetObjectiveResponse{ResultJson: []byte(`{"objective":{"objective_id":"` + req.GetObjectiveId() + `","status":"completed"}}`)}, nil
}
func (f *fakeConsoleKernel) CreateObjective(_ context.Context, _ *vraxterv1.CreateObjectiveRequest) (*vraxterv1.CreateObjectiveResponse, error) {
	return &vraxterv1.CreateObjectiveResponse{ResultJson: []byte(`{"objective":{"objective_id":"obj-new","status":"completed"}}`)}, nil
}
func (f *fakeConsoleKernel) ResumeObjective(_ context.Context, req *vraxterv1.ResumeObjectiveRequest) (*vraxterv1.ResumeObjectiveResponse, error) {
	return &vraxterv1.ResumeObjectiveResponse{ResultJson: []byte(`{"objective":{"objective_id":"` + req.GetObjectiveId() + `","status":"running"}}`)}, nil
}
func (f *fakeConsoleKernel) AbortObjective(_ context.Context, req *vraxterv1.AbortObjectiveRequest) (*vraxterv1.AbortObjectiveResponse, error) {
	return &vraxterv1.AbortObjectiveResponse{ResultJson: []byte(`{"objective":{"objective_id":"` + req.GetObjectiveId() + `","status":"aborted"}}`)}, nil
}
func (f *fakeConsoleKernel) ExportEvidence(_ context.Context, _ *vraxterv1.ExportEvidenceRequest) (*vraxterv1.ExportEvidenceResponse, error) {
	return &vraxterv1.ExportEvidenceResponse{BundleJson: f.evidenceJSON}, nil
}
func (f *fakeConsoleKernel) ListCapabilities(_ context.Context, _ *vraxterv1.ListCapabilitiesRequest) (*vraxterv1.ListCapabilitiesResponse, error) {
	return &vraxterv1.ListCapabilitiesResponse{CapabilitiesJson: []byte(`[{"capability_id":"tls.audit","provider_name":"tls-cert-audit","read_only":true}]`)}, nil
}
func (f *fakeConsoleKernel) ListSkills(_ context.Context, _ *vraxterv1.ListSkillsRequest) (*vraxterv1.ListSkillsResponse, error) {
	return &vraxterv1.ListSkillsResponse{Skills: []*vraxterv1.SkillInfo{{Name: "tls-cert-audit", Version: "1.0.0", TrustTier: "corporate"}}}, nil
}
func (f *fakeConsoleKernel) InspectSkill(_ context.Context, req *vraxterv1.InspectSkillRequest) (*vraxterv1.InspectSkillResponse, error) {
	return &vraxterv1.InspectSkillResponse{Skill: &vraxterv1.SkillInfo{Name: req.GetName(), Version: "1.0.0"}}, nil
}
func (f *fakeConsoleKernel) ExecuteSkill(_ context.Context, req *vraxterv1.ExecuteSkillRequest) (*vraxterv1.ExecuteSkillResponse, error) {
	return &vraxterv1.ExecuteSkillResponse{ResultJson: []byte(`{"skill":"` + req.GetSkillName() + `","status":"completed"}`)}, nil
}
func (f *fakeConsoleKernel) ListRevocations(_ context.Context, _ *vraxterv1.ListRevocationsRequest) (*vraxterv1.ListRevocationsResponse, error) {
	items := make([]map[string]string, 0, len(f.revokedSubjs))
	for _, s := range f.revokedSubjs {
		items = append(items, map[string]string{"revocation_id": "rev-" + s, "kind": "principal", "subject": s})
	}
	raw, _ := json.Marshal(items)
	return &vraxterv1.ListRevocationsResponse{RevocationsJson: raw}, nil
}
func (f *fakeConsoleKernel) Revoke(_ context.Context, req *vraxterv1.RevokeRequest) (*vraxterv1.RevokeResponse, error) {
	if req.GetKind() == "principal" {
		f.revokedSubjs = append(f.revokedSubjs, req.GetSubject())
	}
	return &vraxterv1.RevokeResponse{RevocationJson: []byte(`{"revocation_id":"rev-1","kind":"` + req.GetKind() + `","subject":"` + req.GetSubject() + `"}`)}, nil
}
func (f *fakeConsoleKernel) ConfigHistory(_ context.Context, _ *vraxterv1.ConfigHistoryRequest) (*vraxterv1.ConfigHistoryResponse, error) {
	return &vraxterv1.ConfigHistoryResponse{VersionsJson: []byte(`[{"version":1,"config_hash":"abc123","author":"boot","validation_status":"valid"}]`)}, nil
}
func (f *fakeConsoleKernel) ConfigDiff(_ context.Context, _ *vraxterv1.ConfigDiffRequest) (*vraxterv1.ConfigDiffResponse, error) {
	return &vraxterv1.ConfigDiffResponse{DiffsJson: []byte(`[{"path":"ooda.max_parallel_actions","before":"4","after":"6","change":"modified"}]`)}, nil
}
func (f *fakeConsoleKernel) ConfigRollback(_ context.Context, _ *vraxterv1.ConfigRollbackRequest) (*vraxterv1.ConfigRollbackResponse, error) {
	return &vraxterv1.ConfigRollbackResponse{VersionJson: []byte(`{"version":2,"validation_status":"valid"}`)}, nil
}
func (f *fakeConsoleKernel) ApplySignedProposal(_ context.Context, _ *vraxterv1.ApplySignedProposalRequest) (*vraxterv1.ApplySignedProposalResponse, error) {
	return &vraxterv1.ApplySignedProposalResponse{VersionJson: []byte(`{"version":2,"validation_status":"valid"}`)}, nil
}
func (f *fakeConsoleKernel) ListSessions(_ context.Context, _ *vraxterv1.ListSessionsRequest) (*vraxterv1.ListSessionsResponse, error) {
	return &vraxterv1.ListSessionsResponse{Sessions: []*vraxterv1.Session{{SessionId: "s-1", Title: "Ops", Status: "open"}}}, nil
}
func (f *fakeConsoleKernel) GetSession(_ context.Context, req *vraxterv1.GetSessionRequest) (*vraxterv1.GetSessionResponse, error) {
	return &vraxterv1.GetSessionResponse{Session: &vraxterv1.Session{SessionId: req.GetSessionId(), Title: "Ops"}}, nil
}
func (f *fakeConsoleKernel) CreateSession(_ context.Context, req *vraxterv1.CreateSessionRequest) (*vraxterv1.CreateSessionResponse, error) {
	return &vraxterv1.CreateSessionResponse{Session: &vraxterv1.Session{SessionId: "s-new", Title: req.GetTitle()}}, nil
}
func (f *fakeConsoleKernel) Converse(_ context.Context, req *vraxterv1.ConverseRequest) (*vraxterv1.ConverseResponse, error) {
	return &vraxterv1.ConverseResponse{SessionId: req.GetSessionId(), AssistantMessage: "Kernel reply"}, nil
}
func (f *fakeConsoleKernel) ResolvePlan(req *vraxterv1.ResolvePlanRequest, stream vraxterv1.SessionService_ResolvePlanServer) error {
	if f.forceRPCErr != nil {
		return f.forceRPCErr
	}
	return stream.Send(&vraxterv1.ConverseProgressEvent{
		SessionId: req.GetSessionId(), Stage: "completed",
		FinalResponse: &vraxterv1.ConverseResponse{SessionId: req.GetSessionId(), AssistantMessage: "Plan resolved"},
	})
}
func (f *fakeConsoleKernel) SearchPlaybooks(_ context.Context, _ *vraxterv1.SearchPlaybooksRequest) (*vraxterv1.SearchPlaybooksResponse, error) {
	return &vraxterv1.SearchPlaybooksResponse{Playbooks: []*vraxterv1.Playbook{{PlaybookId: "pb-1", Title: "TLS"}}}, nil
}
func (f *fakeConsoleKernel) QueryBlastRadius(_ context.Context, req *vraxterv1.QueryBlastRadiusRequest) (*vraxterv1.QueryBlastRadiusResponse, error) {
	return &vraxterv1.QueryBlastRadiusResponse{RootNodeId: req.GetRootNodeId(), Nodes: []*vraxterv1.AssetNode{{NodeId: req.GetRootNodeId()}}}, nil
}
func (f *fakeConsoleKernel) SubscribeTelemetry(req *vraxterv1.SubscribeTelemetryRequest, stream vraxterv1.EventService_SubscribeTelemetryServer) error {
	return stream.Send(&vraxterv1.SubscribeTelemetryResponse{
		Event: &vraxterv1.TelemetryEvent{Id: "ev-1", Kind: "ooda.tick", TenantId: req.GetTenantId(), VerticalId: req.GetVerticalId(), DetailsJson: []byte(`{"ok":true}`)},
	})
}

func startTestBFF(t *testing.T, k *fakeConsoleKernel, nowFn func() time.Time) *BFF {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	vraxterv1.RegisterConfigServiceServer(gs, k)
	vraxterv1.RegisterAuditServiceServer(gs, k)
	vraxterv1.RegisterApprovalServiceServer(gs, k)
	vraxterv1.RegisterObjectiveServiceServer(gs, k)
	vraxterv1.RegisterAdminServiceServer(gs, k)
	vraxterv1.RegisterSkillServiceServer(gs, k)
	vraxterv1.RegisterSessionServiceServer(gs, k)
	vraxterv1.RegisterTopologyServiceServer(gs, k)
	vraxterv1.RegisterPlaybookServiceServer(gs, k)
	vraxterv1.RegisterEventServiceServer(gs, k)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop(); _ = lis.Close() })

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	bff, err := NewBFF(conn, Config{
		TenantID: "default", VerticalID: "vraxter-sentinel",
		BootstrapToken: "secret-tok", SessionTTL: 5 * time.Minute, Now: nowFn,
	})
	if err != nil {
		t.Fatalf("NewBFF: %v", err)
	}
	return bff
}

func makeSignedEvidenceJSON(t *testing.T) []byte {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	doc := map[string]any{
		"bundle_version": 1, "bundle_id": "b-1", "objective_id": "obj-1",
		"assurance_level": "local_host_key", "audit_seq_from": 1, "audit_seq_to": 2,
		"audit_head_hash": "abc", "signer_pub_key": hex.EncodeToString(pub), "signature": "",
	}
	raw, _ := json.Marshal(doc)
	canon, err := hubclient.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatalf("CanonicalizeJSON: %v", err)
	}
	doc["signature"] = hex.EncodeToString(ed25519.Sign(priv, canon))
	out, _ := json.Marshal(doc)
	return out
}

func TestBFF_MultiRoleRBAC_ProposalBuilder_Evidence_SSE_AndSecurity(t *testing.T) {
	cur := time.Date(2026, 12, 5, 22, 0, 0, 0, time.UTC)
	k := &fakeConsoleKernel{
		configJSON: []byte(`{"tenant_id":"default","vertical_id":"vraxter-sentinel","security":{"rbac":{"bindings":[` +
			`{"principal_id":"local-admin","role":"security_admin"},` +
			`{"principal_id":"maria.viewer","role":"viewer"},` +
			`{"principal_id":"diego.ops","role":"operator"},` +
			`{"principal_id":"carol.id","role":"identity_admin"},` +
			`{"principal_id":"paul.pol","role":"policy_admin"},` +
			`{"principal_id":"kate.crypto","role":"crypto_admin"}` +
			`]}}}`),
		evidenceJSON: makeSignedEvidenceJSON(t),
	}
	bff := startTestBFF(t, k, func() time.Time { return cur })

	// 1. Embedded SPA + TUI tokens + strict CSP (zero unsafe-inline)
	for _, path := range []string{"/", "/assets/tokens.css", "/assets/app.css", "/assets/app.js"} {
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || strings.Contains(rec.Header().Get("Content-Security-Policy"), "unsafe-inline") {
			t.Fatalf("GET %s failed or weak CSP: code=%d csp=%q", path, rec.Code, rec.Header().Get("Content-Security-Policy"))
		}
	}

	loginAs := func(op string) (*http.Cookie, string, int) {
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login",
			strings.NewReader(`{"token":"secret-tok","operator":"`+op+`"}`)))
		if rec.Code != http.StatusOK {
			return nil, "", rec.Code
		}
		var body struct{ CSRFToken string `json:"csrf_token"` }
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Result().Cookies()[0], body.CSRFToken, rec.Code
	}
	doReq := func(method, path, body string, c *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if c != nil {
			req.AddCookie(c)
		}
		if csrf != "" {
			req.Header.Set(csrfHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, req)
		return rec
	}

	// Unknown principal rejected when RBAC bindings exist
	if _, _, code := loginAs("intruder"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unbound principal, got %d", code)
	}

	// 2. VIEWER role: read-only OK, ALL mutations 403 Forbidden
	vc, vcsrf, code := loginAs("maria.viewer")
	if code != http.StatusOK {
		t.Fatalf("viewer login failed: %d", code)
	}
	for _, ep := range []string{
		"/api/auth/me", "/api/health", "/api/config", "/api/operations/objectives",
		"/api/operations/objectives/get?objective_id=obj-1", "/api/operations/approvals",
		"/api/capabilities", "/api/skills", "/api/skills/inspect?name=tls-cert-audit",
		"/api/intelligence/sessions", "/api/intelligence/sessions/get?session_id=s-1",
		"/api/intelligence/playbooks?q=tls", "/api/topology/blast?root=edge-gw-01",
		"/api/audit/verify", "/api/audit/query", "/api/evidence/export?objective_id=obj-1",
		"/api/admin/revocations", "/api/admin/config/history", "/api/admin/config/diff?from=1&to=1",
		"/api/hub/skills",
	} {
		if r := doReq(http.MethodGet, ep, "", vc, ""); r.Code != http.StatusOK {
			t.Fatalf("viewer GET %s failed: %d %s", ep, r.Code, r.Body.String())
		}
	}
	// Viewer verify evidence MUST fail closed when trusted_pub_key is omitted (A2-DIST-06),
	// and succeed when explicit trusted_pub_key is provided.
	if r := doReq(http.MethodPost, "/api/evidence/verify", `{"objective_id":"obj-1"}`, vc, vcsrf); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when trusted_pub_key omitted, got %d %s", r.Code, r.Body.String())
	}
	var evHdr struct {
		SignerPubKey string `json:"signer_pub_key"`
	}
	_ = json.Unmarshal(k.evidenceJSON, &evHdr)
	if r := doReq(http.MethodPost, "/api/evidence/verify", `{"objective_id":"obj-1","trusted_pub_key":"`+evHdr.SignerPubKey+`"}`, vc, vcsrf); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"signature_valid":true`) {
		t.Fatalf("viewer verify evidence failed: %d %s", r.Code, r.Body.String())
	}
	// Viewer CANNOT execute skills, revoke, or rollback
	for _, mut := range []struct{ p, b string }{
		{"/api/skills/execute", `{"skill_name":"tls-cert-audit"}`},
		{"/api/admin/revoke", `{"kind":"principal","subject":"x"}`},
		{"/api/admin/rbac/prepare-proposal", `{"principal_id":"x","role":"viewer"}`},
		{"/api/admin/config/rollback", `{"target_version":1}`},
		{"/api/hub/install", `{"name":"tls-cert-audit"}`},
	} {
		if r := doReq(http.MethodPost, mut.p, mut.b, vc, vcsrf); r.Code != http.StatusForbidden {
			t.Fatalf("expected viewer 403 on %s, got %d", mut.p, r.Code)
		}
	}

	// 3. OPERATOR role: operations & intelligence OK, admin 403
	oc, ocsrf, _ := loginAs("diego.ops")
	for _, mut := range []struct{ p, b string }{
		{"/api/operations/objectives/create", `{"title":"t"}`},
		{"/api/operations/objectives/resume", `{"objective_id":"obj-1"}`},
		{"/api/operations/objectives/abort", `{"objective_id":"obj-1","reason":"stop"}`},
		{"/api/operations/approvals/resolve", `{"approval_id":"apr-1","nonce":"n-1","decision":"approve"}`},
		{"/api/skills/execute", `{"skill_name":"tls-cert-audit","input":{}}`},
		{"/api/intelligence/sessions/create", `{"title":"Triage"}`},
		{"/api/intelligence/converse", `{"session_id":"s-1","message":"hi"}`},
		{"/api/intelligence/resolve-plan", `{"session_id":"s-1","plan_id":"p-1","approved":true}`},
	} {
		if r := doReq(http.MethodPost, mut.p, mut.b, oc, ocsrf); r.Code != http.StatusOK {
			t.Fatalf("operator POST %s failed: %d %s", mut.p, r.Code, r.Body.String())
		}
	}
	if r := doReq(http.MethodPost, "/api/admin/revoke", `{"kind":"principal","subject":"x"}`, oc, ocsrf); r.Code != http.StatusForbidden {
		t.Fatalf("expected operator 403 on revoke, got %d", r.Code)
	}

	// 4. IDENTITY_ADMIN: RBAC Proposal Builder (upsert + remove) + Revoke OK, Policy 403
	ic, icsrf, _ := loginAs("carol.id")
	if r := doReq(http.MethodPost, "/api/admin/rbac/prepare-proposal", `{"action":"upsert","principal_id":"new.ops","role":"operator","reason":"onboard"}`, ic, icsrf); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "prepared_unsigned") {
		t.Fatalf("identity_admin prepare-proposal failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/admin/rbac/prepare-proposal", `{"action":"remove","principal_id":"maria.viewer","reason":"offboard"}`, ic, icsrf); r.Code != http.StatusOK {
		t.Fatalf("identity_admin remove proposal failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/admin/revoke", `{"kind":"principal","subject":"maria.viewer","reason":"revoked"}`, ic, icsrf); r.Code != http.StatusOK {
		t.Fatalf("identity_admin revoke failed: %d %s", r.Code, r.Body.String())
	}
	// Maria's active session is IMMEDIATELY dead (401) and re-login is blocked (403)!
	if r := doReq(http.MethodGet, "/api/health", "", vc, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked viewer session 401, got %d", r.Code)
	}
	if _, _, code := loginAs("maria.viewer"); code != http.StatusForbidden {
		t.Fatalf("expected revoked principal re-login 403, got %d", code)
	}
	if r := doReq(http.MethodPost, "/api/admin/config/rollback", `{"target_version":1}`, ic, icsrf); r.Code != http.StatusForbidden {
		t.Fatalf("expected identity_admin 403 on rollback, got %d", r.Code)
	}

	// 5. POLICY_ADMIN: Rollback + Apply Proposal OK, Identity Revoke 403
	pc, pcsrf, _ := loginAs("paul.pol")
	if r := doReq(http.MethodPost, "/api/admin/config/rollback", `{"target_version":1,"reason":"revert"}`, pc, pcsrf); r.Code != http.StatusOK {
		t.Fatalf("policy_admin rollback failed: %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/admin/config/apply-proposal", `{"proposal":{"proposal_id":"p1"}}`, pc, pcsrf); r.Code != http.StatusOK {
		t.Fatalf("policy_admin apply-proposal failed: %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/admin/revoke", `{"kind":"principal","subject":"x"}`, pc, pcsrf); r.Code != http.StatusForbidden {
		t.Fatalf("expected policy_admin 403 on revoke, got %d", r.Code)
	}

	// 6. SSE Telemetry Stream + CSRF failure + TTL expiry + Logout + RPC error mapping
	sseCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	sseReq := httptest.NewRequest(http.MethodGet, "/api/events/stream", nil).WithContext(sseCtx)
	sseReq.AddCookie(oc)
	sseRec := httptest.NewRecorder()
	bff.ServeHTTP(sseRec, sseReq)
	if sseRec.Header().Get("Content-Type") != "text/event-stream" || !strings.Contains(sseRec.Body.String(), "event: telemetry") {
		t.Fatalf("unexpected SSE output: %q", sseRec.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/skills/execute", `{"skill_name":"x"}`, oc, "wrong-csrf"); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad CSRF, got %d", r.Code)
	}
	k.forceRPCErr = status.Error(codes.Unavailable, "down")
	if r := doReq(http.MethodPost, "/api/intelligence/resolve-plan", `{"session_id":"s-1","plan_id":"p-1"}`, oc, ocsrf); r.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on gRPC error, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/auth/logout", `{}`, oc, ocsrf); r.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", r.Code)
	}
	cur = cur.Add(10 * time.Minute)
	if r := doReq(http.MethodGet, "/api/health", "", pc, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after TTL expiry, got %d", r.Code)
	}

	// 7. Edge cases, validation 400s, method 405s, 404, Hub error branches, and crypto_admin
	if _, err := NewBFF(nil, Config{}); err == nil {
		t.Fatal("expected error on nil grpc conn")
	}
	if bff.BootstrapToken() != "secret-tok" {
		t.Fatalf("unexpected token: %q", bff.BootstrapToken())
	}
	if _, err := Assets(); err != nil {
		t.Fatalf("Assets() failed: %v", err)
	}
	if r := doReq(http.MethodGet, "/not-found", "", nil, ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", r.Code)
	}
	for _, m405 := range []struct{ m, p string }{
		{http.MethodPost, "/assets/tokens.css"},
		{http.MethodPost, "/assets/app.js"},
		{http.MethodGet, "/api/auth/login"},
	} {
		if r := doReq(m405.m, m405.p, "", nil, ""); r.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 on %s %s, got %d", m405.m, m405.p, r.Code)
		}
	}
	if r := doReq(http.MethodPost, "/api/auth/login", `{"token":"wrong"}`, nil, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/api/health", "", nil, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without cookie, got %d", r.Code)
	}

	ac, acsrf, _ := loginAs("local-admin")
	for _, badGet := range []string{
		"/api/operations/objectives/get", "/api/skills/inspect",
		"/api/intelligence/sessions/get", "/api/topology/blast", "/api/evidence/export",
	} {
		if r := doReq(http.MethodGet, badGet, "", ac, ""); r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on GET %s, got %d", badGet, r.Code)
		}
	}
	for _, badPost := range []struct{ p, b string }{
		{"/api/operations/objectives/create", ``},
		{"/api/operations/objectives/resume", `{}`},
		{"/api/operations/objectives/abort", `{}`},
		{"/api/operations/approvals/resolve", `{bad`},
		{"/api/skills/execute", `{}`},
		{"/api/intelligence/sessions/create", `{bad`},
		{"/api/intelligence/converse", `{}`},
		{"/api/intelligence/resolve-plan", `{}`},
		{"/api/evidence/verify", `{}`},
		{"/api/admin/revoke", `{bad`},
		{"/api/admin/config/rollback", `{bad`},
		{"/api/admin/config/apply-proposal", `{}`},
		{"/api/admin/rbac/prepare-proposal", `{"principal_id":"*","role":"viewer"}`},
		{"/api/admin/rbac/prepare-proposal", `{"principal_id":"u1","role":"root"}`},
		{"/api/hub/install", `{}`},
	} {
		if r := doReq(http.MethodPost, badPost.p, badPost.b, ac, acsrf); r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on POST %s, got %d", badPost.p, r.Code)
		}
	}
	// Bad pubkey on verify evidence returns signature_valid:false cleanly
	if r := doReq(http.MethodPost, "/api/evidence/verify", `{"objective_id":"obj-1","trusted_pub_key":"bad"}`, ac, acsrf); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"signature_valid":false`) {
		t.Fatalf("expected signature_valid:false, got %d %s", r.Code, r.Body.String())
	}
	// Hub unconfigured + bad key branches + crypto_admin login
	kc, kcsrf, _ := loginAs("kate.crypto")
	if r := doReq(http.MethodPost, "/api/hub/install", `{"name":"tls-cert-audit"}`, kc, kcsrf); r.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on unconfigured hub install, got %d", r.Code)
	}
	bff.cfg.HubRegistryURL = "https://hub.vraxter.io/registry"
	bff.cfg.HubRootPubKeyHex = "bad"
	if r := doReq(http.MethodGet, "/api/hub/skills", "", kc, ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"available":false`) {
		t.Fatalf("expected unavailable hub on bad root key, got %d %s", r.Code, r.Body.String())
	}
	bff.cfg.HubRootPubKeyHex = "4468ee791ec402d63c4b60fc81d1bb2683657c4c400004033cb08194617cf3cc"
	bff.cfg.HubAuthorPubKeyHex = "bad"
	if r := doReq(http.MethodGet, "/api/hub/skills", "", kc, ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"available":false`) {
		t.Fatalf("expected unavailable hub on bad author key, got %d %s", r.Code, r.Body.String())
	}
	bff.RevokeSession(kc.Value)
	if r := doReq(http.MethodGet, "/api/health", "", kc, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after RevokeSession, got %d", r.Code)
	}
}

func TestBFF_ExecutiveAssetsAndZeroInlineStyleGuard(t *testing.T) {
	jsRaw, err := consoleAssets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(jsRaw)
	for _, needle := range []string{
		"function extractApprovalMeta(",
		"function extractEvidenceReports(",
		"EXECUTIVE SECURITY FINDINGS",
		"SecretBroker Zero-Leak",
		"timestamp_unix_ns",
		"topo-canvas",
		"Air-Gap Local Mirror",
	} {
		if !strings.Contains(js, needle) {
			t.Errorf("app.js missing expected executive UX helper/marker: %q", needle)
		}
	}
	if strings.Contains(js, "style=") {
		t.Errorf("app.js must not inject inline style= attributes (strict CSP zero unsafe-inline)")
	}
}
