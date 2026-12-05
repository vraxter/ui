package tui

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
)

type fakeP2Workstation struct {
	fakeWorkstationServer
	vraxterv1.UnimplementedObjectiveServiceServer
	vraxterv1.UnimplementedAdminServiceServer

	p2Err error
}

func (f *fakeP2Workstation) GetConfig(_ context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	cfg := `{"cognitive":{"enabled":false},"security":{"airgap_mode":true,"rbac":{"bindings":[{"principal_id":"id-adm","role":"identity_admin"},{"principal_id":"pol-adm","role":"policy_admin"},{"principal_id":"cry-adm","role":"crypto_admin"},{"principal_id":"op-1","role":"operator"}]}},"license":{"status":"OFFLINE ENTERPRISE OK"}}`
	return &vraxterv1.GetConfigResponse{
		TenantId:   req.GetTenantId(),
		VerticalId: req.GetVerticalId(),
		AirgapMode: true,
		ConfigJson: []byte(cfg),
	}, nil
}

func (f *fakeP2Workstation) ExecuteSkill(_ context.Context, req *vraxterv1.ExecuteSkillRequest) (*vraxterv1.ExecuteSkillResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ExecuteSkillResponse{
		ResultJson: []byte(`{"skill":"` + req.GetSkillName() + `","verdict":"safe","score":99}`),
	}, nil
}

func (f *fakeP2Workstation) ListObjectives(_ context.Context, _ *vraxterv1.ListObjectivesRequest) (*vraxterv1.ListObjectivesResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ListObjectivesResponse{
		ObjectivesJson: []byte(`[{"objective_id":"obj-42","title":"Verify Sensor Fleet","status":"completed","active_plan_version":2},{"objective_id":"obj-99","title":"Patch Edge","status":"failed","active_plan_version":1,"failure_reason":"policy denied"}]`),
	}, nil
}

func (f *fakeP2Workstation) ResumeObjective(_ context.Context, req *vraxterv1.ResumeObjectiveRequest) (*vraxterv1.ResumeObjectiveResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ResumeObjectiveResponse{ResultJson: []byte(`{"objective_id":"` + req.GetObjectiveId() + `","status":"completed"}`)}, nil
}

func (f *fakeP2Workstation) AbortObjective(_ context.Context, req *vraxterv1.AbortObjectiveRequest) (*vraxterv1.AbortObjectiveResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.AbortObjectiveResponse{ResultJson: []byte(`{"objective_id":"` + req.GetObjectiveId() + `","status":"aborted"}`)}, nil
}

func (f *fakeP2Workstation) ExportEvidence(_ context.Context, req *vraxterv1.ExportEvidenceRequest) (*vraxterv1.ExportEvidenceResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ExportEvidenceResponse{
		BundleJson: []byte(`{"schema_version":"vraxter.evidence.v1","verification_mode":"externally_anchored","objective_id":"` + req.GetObjectiveId() + `","bundle_hash":"sha256-aaaabbbbccccdddd","signature":"ed25519-1111222233334444"}`),
	}, nil
}

func (f *fakeP2Workstation) ListCapabilities(_ context.Context, _ *vraxterv1.ListCapabilitiesRequest) (*vraxterv1.ListCapabilitiesResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ListCapabilitiesResponse{
		CapabilitiesJson: []byte(`[{"capability_id":"sensor.guard","provider_name":"sensor-guard-rs","provider_version":"1.0.0","trust_tier":"corporate","read_only":true,"risk_class":"low"},{"capability_id":"ot.valve.write","provider_name":"ot-sidecar","provider_version":"1.0.0","trust_tier":"signed","read_only":false,"risk_class":"high"}]`),
	}, nil
}

func (f *fakeP2Workstation) ConfigHistory(_ context.Context, _ *vraxterv1.ConfigHistoryRequest) (*vraxterv1.ConfigHistoryResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ConfigHistoryResponse{
		VersionsJson: []byte(`[{"version":3,"prev_version":2,"config_hash":"cafebabe12345678","author":"policy-admin","reason":"strict airgap","validation_status":"valid"}]`),
	}, nil
}

func (f *fakeP2Workstation) ConfigDiff(_ context.Context, _ *vraxterv1.ConfigDiffRequest) (*vraxterv1.ConfigDiffResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ConfigDiffResponse{
		DiffsJson: []byte(`[{"path":"security.airgap_mode","before":"false","after":"true","change":"modified"}]`),
	}, nil
}

func (f *fakeP2Workstation) ConfigRollback(_ context.Context, req *vraxterv1.ConfigRollbackRequest) (*vraxterv1.ConfigRollbackResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ConfigRollbackResponse{
		VersionJson: []byte(`{"version":4,"prev_version":3,"config_hash":"deadbeef87654321","author":"policy-admin","reason":"rollback","validation_status":"valid"}`),
	}, nil
}

func (f *fakeP2Workstation) ListRevocations(_ context.Context, _ *vraxterv1.ListRevocationsRequest) (*vraxterv1.ListRevocationsResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.ListRevocationsResponse{
		RevocationsJson: []byte(`[{"revocation_id":"rev-101","kind":"principal","subject":"old-admin","revoked_by":"id-adm","reason":"rotated"}]`),
	}, nil
}

func (f *fakeP2Workstation) Revoke(_ context.Context, req *vraxterv1.RevokeRequest) (*vraxterv1.RevokeResponse, error) {
	if f.p2Err != nil {
		return nil, f.p2Err
	}
	return &vraxterv1.RevokeResponse{
		RevocationJson: []byte(`{"revocation_id":"rev-202","kind":"` + req.GetKind() + `","subject":"` + req.GetSubject() + `","reason":"` + req.GetReason() + `"}`),
	}, nil
}

func newFakeP2Client(t *testing.T, srv *fakeP2Workstation) *rpc.Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	vraxterv1.RegisterConfigServiceServer(gs, srv)
	vraxterv1.RegisterEventServiceServer(gs, srv)
	vraxterv1.RegisterApprovalServiceServer(gs, srv)
	vraxterv1.RegisterSkillServiceServer(gs, srv)
	vraxterv1.RegisterAuditServiceServer(gs, srv)
	vraxterv1.RegisterSessionServiceServer(gs, srv)
	vraxterv1.RegisterTopologyServiceServer(gs, srv)
	vraxterv1.RegisterPlaybookServiceServer(gs, srv)
	vraxterv1.RegisterObjectiveServiceServer(gs, srv)
	vraxterv1.RegisterAdminServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	cli, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "bufconn",
		Scope:    rpc.Scope{TenantID: "default", VerticalID: "secops"},
		DialContext: func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		},
	})
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestP2SlashCommandsInspectorAndViews(t *testing.T) {
	t.Parallel()
	srv := &fakeP2Workstation{fakeWorkstationServer: fakeWorkstationServer{auditValid: true}}
	cli := newFakeP2Client(t, srv)

	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	u, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	m = u.(Model)

	// Snapshot populates P1/P2/P4 inspector metrics & separated RBAC roles.
	u, _ = m.Update(fetchSnapshotCmd(context.Background(), cli)())
	m = u.(Model)
	if m.metrics.ObjectivesCount != 2 || m.metrics.CapabilitiesCount != 2 || m.metrics.ConfigVersion != 3 || m.metrics.RevocationsCount != 1 {
		t.Fatalf("unexpected P2 snapshot metrics: %+v", m.metrics)
	}

	// Verify [3] SYS & QUOTA inspector renders OBJECTIVES & GOVERNANCE section.
	m.inspectorOpen = true
	m.inspectorTab = tabSysQuota
	m.syncLayout()
	sysPlain := stripANSI(m.View().Content)
	for _, want := range []string{"OBJECTIVES & GOVERNANCE", "Objectives:", "Capabilities:", "Config Version:", "v3 (valid)", "Revocations:"} {
		if !strings.Contains(sysPlain, want) {
			t.Errorf("SYS & QUOTA view missing %q", want)
		}
	}

	// Verify [2] ROOM inspector renders separated admin roles.
	m.inspectorTab = tabRoom
	roomPlain := stripANSI(m.View().Content)
	for _, want := range []string{"identity_admin", "policy_admin", "crypto_admin"} {
		if !strings.Contains(roomPlain, want) {
			t.Errorf("ROOM view missing separated role %q", want)
		}
	}

	// Execute all 11 P1/P2/P4 slash commands end-to-end against fake gRPC server.
	commands := []string{
		"/capabilities",
		"/objectives",
		`/run sensor-guard-rs {"temp":22}`,
		"/evidence obj-42",
		"/resume obj-42",
		"/abort obj-42 operator stop",
		"/config-history",
		"/config-diff 1 2",
		"/config-rollback 1 emergency",
		"/revocations",
		"/revoke principal demo-op rotated",
	}
	for _, raw := range commands {
		cmd := m.dispatchInput(raw)
		if cmd == nil {
			t.Fatalf("expected non-nil tea.Cmd for %q", raw)
		}
		msg := cmd()
		u, _ = m.Update(msg)
		m = u.(Model)
	}

	var allRendered []string
	for _, e := range m.entries {
		allRendered = append(allRendered, stripANSI(renderFeedEntry(e, 100)))
	}
	feed := strings.Join(allRendered, "\n")
	for _, want := range []string{
		"CAPABILITY REGISTRY (2)",
		"PERSISTENT OBJECTIVES (2)",
		"Direct Wazero execution succeeded",
		"Signed forensic EvidenceBundle",
		"OBJECTIVE RESUME OK",
		"OBJECTIVE ABORT OK",
		"CANONICAL CONFIG HISTORY",
		"CONFIG DIFF v1 -> v2",
		"CONFIG ROLLBACK APPLIED",
		"ACTIVE REVOCATIONS (1)",
		"PRINCIPAL / CREDENTIAL REVOKED",
	} {
		if !strings.Contains(feed, want) {
			t.Errorf("transcript missing %q after P2 slash commands", want)
		}
	}

	// Verify /help renders the new commands.
	_ = m.dispatchInput("/help")
	helpPlain := stripANSI(renderHelpCard(100))
	for _, want := range []string{"/capabilities", "/objectives", "/run", "/evidence", "/config-history", "/revocations"} {
		if !strings.Contains(helpPlain, want) {
			t.Errorf("help card missing %q", want)
		}
	}
}

func TestP2SlashValidationAndErrorPaths(t *testing.T) {
	t.Parallel()
	srv := &fakeP2Workstation{
		fakeWorkstationServer: fakeWorkstationServer{auditValid: true},
		p2Err:                 status.Error(codes.PermissionDenied, "denied"),
	}
	cli := newFakeP2Client(t, srv)
	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = u.(Model)

	// Usage validation warnings (nil cmd)
	for _, bad := range []string{
		"/run",
		"/run sensor-guard-rs {not-json",
		"/evidence",
		"/resume",
		"/abort",
		"/config-diff 1",
		"/config-diff a b",
		"/config-rollback",
		"/config-rollback 0",
		"/revoke principal",
	} {
		if cmd := m.dispatchInput(bad); cmd != nil {
			t.Fatalf("expected nil cmd on usage error %q", bad)
		}
	}

	// RPC error handling across all 10 message types
	for _, raw := range []string{
		"/capabilities",
		"/objectives",
		"/run sensor-guard-rs",
		"/evidence obj-1",
		"/resume obj-1",
		"/abort obj-1",
		"/config-history",
		"/config-diff 1 2",
		"/config-rollback 1",
		"/revocations",
		"/revoke principal x",
	} {
		cmd := m.dispatchInput(raw)
		if cmd == nil {
			t.Fatalf("expected cmd for %q", raw)
		}
		u, _ = m.Update(cmd())
		m = u.(Model)
	}

	// Empty list handlers & prettyJSONSnippet edge cases
	emptyMsgs := []tea.Msg{
		capabilitiesListedMsg{},
		objectivesListedMsg{},
		configHistoryMsg{},
		configDiffMsg{fromVer: 1, toVer: 2},
		revocationsListedMsg{},
		objectiveMutatedMsg{action: "RESUME", err: errors.New("boom")},
	}
	for _, em := range emptyMsgs {
		u, _ = m.Update(em)
		m = u.(Model)
	}
	if prettyJSONSnippet(nil, 5) != "{}" {
		t.Fatal("expected {} for empty json")
	}
	if prettyJSONSnippet([]byte("not-json"), 5) != "not-json" {
		t.Fatal("expected raw fallback for invalid json")
	}
	longJSON := []byte(`{"a":1,"b":2,"c":3,"d":4,"e":5}`)
	if !strings.Contains(prettyJSONSnippet(longJSON, 2), "more lines") {
		t.Fatal("expected truncation footer in prettyJSONSnippet")
	}

	// Nil client guards for all P2 commands
	nilCmds := []tea.Cmd{
		listCapabilitiesCmd(context.Background(), nil),
		listObjectivesCmd(context.Background(), nil, "", 5),
		executeSkillCmd(context.Background(), nil, "s", nil),
		exportEvidenceCmd(context.Background(), nil, "o"),
		resumeObjectiveCmd(context.Background(), nil, "o"),
		abortObjectiveCmd(context.Background(), nil, "o", "r"),
		configHistoryCmd(context.Background(), nil, 5),
		configDiffCmd(context.Background(), nil, 1, 2),
		configRollbackCmd(context.Background(), nil, 1, "r"),
		listRevocationsCmd(context.Background(), nil, ""),
		revokeCmd(context.Background(), nil, "principal", "u", "r"),
	}
	for _, c := range nilCmds {
		if c() == nil {
			t.Fatal("expected error message from nil-client cmd")
		}
	}
}
