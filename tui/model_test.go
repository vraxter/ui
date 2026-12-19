package tui

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

type fakeWorkstationServer struct {
	vraxterv1.UnimplementedConfigServiceServer
	vraxterv1.UnimplementedEventServiceServer
	vraxterv1.UnimplementedApprovalServiceServer
	vraxterv1.UnimplementedSkillServiceServer
	vraxterv1.UnimplementedAuditServiceServer
	vraxterv1.UnimplementedSessionServiceServer
	vraxterv1.UnimplementedTopologyServiceServer
	vraxterv1.UnimplementedPlaybookServiceServer

	pendingTickets []*vraxterv1.ApprovalTicket
	auditValid     bool
	converseErr    error
	blastErr       error
}

func (f *fakeWorkstationServer) GetHealth(_ context.Context, req *vraxterv1.GetHealthRequest) (*vraxterv1.GetHealthResponse, error) {
	return &vraxterv1.GetHealthResponse{
		Status: &vraxterv1.HealthStatus{
			Running:          true,
			TenantId:         req.GetTenantId(),
			VerticalId:       req.GetVerticalId(),
			AirgapMode:       true,
			AuditValid:       f.auditValid,
			AuditEntries:     19,
			CognitiveCircuit: "closed",
		},
	}, nil
}

func (f *fakeWorkstationServer) GetConfig(_ context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	cfg := `{"cognitive":{"enabled":true,"provider":"ollama","model":"llama3.1","token_window_budget":64000,"base_url":"http://127.0.0.1:11434"},"security":{"airgap_mode":true,"rbac":{"bindings":[{"principal_id":"local-admin","role":"security_admin"},{"principal_id":"analyst-1","role":"viewer"}]}},"license":{"status":"OFFLINE ENTERPRISE OK"}}`
	return &vraxterv1.GetConfigResponse{
		TenantId:   req.GetTenantId(),
		VerticalId: req.GetVerticalId(),
		AirgapMode: true,
		ConfigJson: []byte(cfg),
	}, nil
}

func (f *fakeWorkstationServer) QueryBlastRadius(_ context.Context, req *vraxterv1.QueryBlastRadiusRequest) (*vraxterv1.QueryBlastRadiusResponse, error) {
	if f.blastErr != nil {
		return nil, f.blastErr
	}
	return &vraxterv1.QueryBlastRadiusResponse{
		RootNodeId: req.GetRootNodeId(),
		MaxDepth:   req.GetMaxDepth(),
		Nodes: []*vraxterv1.AssetNode{
			{NodeId: "edge-gw-01", Kind: "gateway", AttributesJson: []byte(`{"name":"edge-gw-01"}`), ExposedPublic: true},
			{NodeId: "db-01", Kind: "postgres", AttributesJson: []byte(`{"name":"ledger-db"}`), Drifted: true},
		},
		Edges:       []*vraxterv1.AssetEdge{{SrcNodeId: "edge-gw-01", Relation: "routes_to", DstNodeId: "db-01"}},
		DepthByNode: map[string]int32{"edge-gw-01": 0, "db-01": 1},
	}, nil
}

func (f *fakeWorkstationServer) ListSkills(_ context.Context, _ *vraxterv1.ListSkillsRequest) (*vraxterv1.ListSkillsResponse, error) {
	return &vraxterv1.ListSkillsResponse{
		Skills: []*vraxterv1.SkillInfo{
			{Name: "tls-cert-audit", Version: "1.0.0", TrustTier: "corporate", WasmSha256: "7057dbabb02d06cffb08f9bf3124f966"},
		},
	}, nil
}

func (f *fakeWorkstationServer) SearchPlaybooks(_ context.Context, _ *vraxterv1.SearchPlaybooksRequest) (*vraxterv1.SearchPlaybooksResponse, error) {
	return &vraxterv1.SearchPlaybooksResponse{
		Playbooks: []*vraxterv1.Playbook{
			{PlaybookId: "pb-1", Title: "TLS Rotation Runbook", Tags: []string{"tls", "cert"}, Resolution: "Rotate leaf cert", VerifiedBy: "local-admin"},
		},
	}, nil
}

func (f *fakeWorkstationServer) PromoteSession(_ context.Context, req *vraxterv1.PromoteSessionRequest) (*vraxterv1.PromoteSessionResponse, error) {
	title := req.GetTitle()
	if title == "" {
		title = "Promoted Runbook"
	}
	return &vraxterv1.PromoteSessionResponse{
		Playbook: &vraxterv1.Playbook{PlaybookId: "pb-prom-1", SourceSessionId: req.GetSessionId(), Title: title, VerifiedBy: "local-admin"},
	}, nil
}

func (f *fakeWorkstationServer) CloseSession(_ context.Context, req *vraxterv1.CloseSessionRequest) (*vraxterv1.CloseSessionResponse, error) {
	return &vraxterv1.CloseSessionResponse{Session: &vraxterv1.Session{SessionId: req.GetSessionId(), Status: "closed"}}, nil
}

func (f *fakeWorkstationServer) QueryAudit(_ context.Context, _ *vraxterv1.QueryAuditRequest) (*vraxterv1.QueryAuditResponse, error) {
	return &vraxterv1.QueryAuditResponse{
		Entries: []*vraxterv1.AuditEntry{{Seq: 21, Kind: "skill_loaded", PrincipalId: "local-admin", Summary: "loaded tls-cert-audit@1.0.0"}},
	}, nil
}

func (f *fakeWorkstationServer) IngestEvent(_ context.Context, _ *vraxterv1.IngestEventRequest) (*vraxterv1.IngestEventResponse, error) {
	raw, _ := json.Marshal(map[string]bool{"ok": true})
	return &vraxterv1.IngestEventResponse{
		EventId:  "ev-1",
		Accepted: true,
		Results:  []*vraxterv1.ActionResult{{Status: "succeeded", OutputJson: raw}},
	}, nil
}

func (f *fakeWorkstationServer) SubscribeTelemetry(req *vraxterv1.SubscribeTelemetryRequest, stream vraxterv1.EventService_SubscribeTelemetryServer) error {
	details := []byte(`{"tokens_used":8400,"fast_queue":4,"slow_queue":1,"ledger_seq":21,"fuel_consumed":7914159,"peak_memory_bytes":4718592}`)
	return stream.Send(&vraxterv1.SubscribeTelemetryResponse{
		Event: &vraxterv1.TelemetryEvent{
			Id:          "tel-1",
			TenantId:    req.GetTenantId(),
			VerticalId:  req.GetVerticalId(),
			Kind:        "ooda.metrics",
			DetailsJson: details,
		},
	})
}

func (f *fakeWorkstationServer) ListPending(_ context.Context, _ *vraxterv1.ListPendingRequest) (*vraxterv1.ListPendingResponse, error) {
	return &vraxterv1.ListPendingResponse{Tickets: f.pendingTickets}, nil
}

func (f *fakeWorkstationServer) ResolveApproval(_ context.Context, req *vraxterv1.ResolveApprovalRequest) (*vraxterv1.ResolveApprovalResponse, error) {
	f.pendingTickets = nil
	return &vraxterv1.ResolveApprovalResponse{
		Ticket:       &vraxterv1.ApprovalTicket{ApprovalId: req.GetApprovalId(), State: req.GetDecision()},
		ActionResult: &vraxterv1.ActionResult{ApprovalId: req.GetApprovalId(), Status: "succeeded"},
	}, nil
}

func (f *fakeWorkstationServer) InspectSkill(_ context.Context, req *vraxterv1.InspectSkillRequest) (*vraxterv1.InspectSkillResponse, error) {
	return &vraxterv1.InspectSkillResponse{
		Skill: &vraxterv1.SkillInfo{
			Name:       req.GetName(),
			Version:    "1.0.0",
			TrustTier:  "corporate",
			WasmSha256: "7057dbabb02d06cffb08f9bf3124f966d86c90a979e9431237a5157eace35ac4",
		},
	}, nil
}

func (f *fakeWorkstationServer) VerifyChain(_ context.Context, _ *vraxterv1.VerifyChainRequest) (*vraxterv1.VerifyChainResponse, error) {
	return &vraxterv1.VerifyChainResponse{
		Valid:              f.auditValid,
		EntriesChecked:     21,
		FirstSeq:           1,
		LastSeq:            21,
		LastHash:           "04e324dea8fc99e16cdbb11c6102a80819ece3003636fec963ab69fe27643f24",
		DualSinkConsistent: f.auditValid,
	}, nil
}

func (f *fakeWorkstationServer) ListSessions(_ context.Context, _ *vraxterv1.ListSessionsRequest) (*vraxterv1.ListSessionsResponse, error) {
	return &vraxterv1.ListSessionsResponse{
		Sessions: []*vraxterv1.Session{{
			SessionId:      "sess-001",
			Title:          "TLS Audit Room",
			OwnerPrincipal: "local-admin",
			Status:         "open",
			Participants: []*vraxterv1.SessionParticipant{
				{Principal: "local-admin", AccessLevel: "owner"},
				{Principal: "analyst-1", AccessLevel: "observer"},
			},
		}},
	}, nil
}

func (f *fakeWorkstationServer) CreateSession(_ context.Context, req *vraxterv1.CreateSessionRequest) (*vraxterv1.CreateSessionResponse, error) {
	return &vraxterv1.CreateSessionResponse{
		Session: &vraxterv1.Session{
			SessionId:      "sess-new-42",
			Title:          req.GetTitle(),
			OwnerPrincipal: "local-admin",
			Status:         "open",
		},
	}, nil
}

func (f *fakeWorkstationServer) GetSession(_ context.Context, req *vraxterv1.GetSessionRequest) (*vraxterv1.GetSessionResponse, error) {
	return &vraxterv1.GetSessionResponse{
		Session: &vraxterv1.Session{
			SessionId:      req.GetSessionId(),
			Title:          "Loaded Session",
			OwnerPrincipal: "local-admin",
			Status:         "open",
			Participants:   []*vraxterv1.SessionParticipant{{Principal: "ops-2", AccessLevel: "collaborator"}},
		},
	}, nil
}

func (f *fakeWorkstationServer) ConverseStream(req *vraxterv1.ConverseRequest, stream vraxterv1.SessionService_ConverseStreamServer) error {
	if f.converseErr != nil {
		return f.converseErr
	}
	plan := &vraxterv1.ExecutionPlan{
		PlanId:    "plan-vrx-01",
		SessionId: "sess-001",
		PlanHash:  "sha256:9e146f95ead38c72",
		Summary:   "Read-only TLS compliance audit",
		Status:    "pending",
		Steps: []*vraxterv1.PlannedStep{
			{StepIndex: 1, Kind: "wasm_skill", Target: "tls-cert-audit", SpecialistId: "compliance", RequiresHitl: false, Rationale: "Probe TLS 1.3 handshake"},
			{StepIndex: 2, Kind: "wasm_skill", Target: "tls-cert-audit", SpecialistId: "auditor", RequiresHitl: true, Rationale: "Seal evidence artifact"},
		},
	}
	if req.GetPlanMode() == "plan_first" {
		_ = stream.Send(&vraxterv1.ConverseProgressEvent{
			SessionId: "sess-001",
			Stage:     "awaiting_plan_approval",
			Detail:    "PlanGate awaiting operator signature",
			Plan:      plan,
		})
		return stream.Send(&vraxterv1.ConverseProgressEvent{
			SessionId: "sess-001",
			Stage:     "completed",
			FinalResponse: &vraxterv1.ConverseResponse{
				SessionId: "sess-001",
				Plan:      plan,
			},
		})
	}
	_ = stream.Send(&vraxterv1.ConverseProgressEvent{
		SessionId:  "sess-001",
		Stage:      "step_started",
		StepIndex:  1,
		TotalSteps: 1,
		Target:     "tls-cert-audit",
		Detail:     "executing WASM skill",
	})
	return stream.Send(&vraxterv1.ConverseProgressEvent{
		SessionId: "sess-001",
		Stage:     "completed",
		FinalResponse: &vraxterv1.ConverseResponse{
			SessionId:        "sess-001",
			AssistantMessage: "## Audit Complete\n\nAll endpoints verified:\n\n```json\n{\"status\": \"PASS\", \"days\": 90}\n```",
			ExecutedActions: []*vraxterv1.ActionResult{
				{Status: "succeeded", FuelConsumed: 4200000, PeakMemoryBytes: 3145728},
			},
			Artifacts: []*vraxterv1.ArtifactOutput{
				{ArtifactId: "art-1", Filename: "tls-audit.json", MediaType: "application/json", Sha256: "abc123def456", ByteSize: 791, StoragePath: "/artifacts/tls-audit.json"},
			},
		},
	})
}

func (f *fakeWorkstationServer) ResolvePlan(req *vraxterv1.ResolvePlanRequest, stream vraxterv1.SessionService_ResolvePlanServer) error {
	return stream.Send(&vraxterv1.ConverseProgressEvent{
		SessionId: req.GetSessionId(),
		Stage:     "completed",
		FinalResponse: &vraxterv1.ConverseResponse{
			SessionId:        req.GetSessionId(),
			AssistantMessage: "ExecutionPlan resolved cleanly.",
		},
	})
}

func newFakeClient(t *testing.T, srvImpl *fakeWorkstationServer) *rpc.Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	vraxterv1.RegisterConfigServiceServer(gs, srvImpl)
	vraxterv1.RegisterEventServiceServer(gs, srvImpl)
	vraxterv1.RegisterApprovalServiceServer(gs, srvImpl)
	vraxterv1.RegisterSkillServiceServer(gs, srvImpl)
	vraxterv1.RegisterAuditServiceServer(gs, srvImpl)
	vraxterv1.RegisterSessionServiceServer(gs, srvImpl)
	vraxterv1.RegisterTopologyServiceServer(gs, srvImpl)
	vraxterv1.RegisterPlaybookServiceServer(gs, srvImpl)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})

	cli, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "bufconn",
		Scope:    rpc.Scope{TenantID: "default", VerticalID: "vraxter-sentinel"},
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

func TestOptionsNormalizeAndDefaults(t *testing.T) {
	t.Parallel()
	if _, err := (Options{}).Normalize(); err == nil {
		t.Fatal("expected error when both Client and Endpoint are empty")
	}
	norm, err := (Options{
		Transport:    rpc.Config{Endpoint: "unix:///run/vraxter.sock"},
		Scope:        rpc.Scope{TenantID: "acme", VerticalID: "vraxter-sentinel"},
		OperatorName: "Diego",
	}).Normalize()
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if norm.RefreshInterval != DefaultRefreshInterval || norm.OperatorName != "Diego" || norm.Scope.TenantID != "acme" {
		t.Fatalf("unexpected normalized options: %+v", norm)
	}
	if _, err := (Options{Transport: rpc.Config{Endpoint: "unix:///tmp/a.sock"}, Scope: rpc.Scope{TenantID: "bad\nscope"}}).Normalize(); err == nil {
		t.Fatal("expected error for control char scope")
	}
	if err := Run(context.Background(), Options{}); err == nil {
		t.Fatal("expected Run with empty options to fail")
	}
}

func stripANSI(s string) string {
	return sgrPattern.ReplaceAllString(s, "")
}

func TestSurfacePrimitivesNoBleedAndMarkdownChroma(t *testing.T) {
	t.Parallel()
	colored := "\x1b[38;2;244;241;234mHello\x1b[0m \x1b[49mWorld\x1b[38;5;208m! \x1b[7mX\x1b[0;38;2;7;8;10;48;2;247;212;178m "
	painted := paintSurface(colored, theme.HexInputBg, 32)
	expectedBg := bgSeq(theme.HexInputBg)
	if !strings.Contains(painted, "\x1b[0m"+expectedBg) {
		t.Fatalf("paintSurface failed to re-apply TrueColor background after SGR reset")
	}
	if strings.Contains(painted, "\x1b[49m") {
		t.Fatalf("paintSurface leaked default-bg SGR 49")
	}
	if !strings.Contains(painted, "\x1b[7m") {
		t.Fatalf("paintSurface clobbered reverse-video cursor SGR 7")
	}
	if !strings.Contains(painted, "48;2;247;212;178m ") {
		t.Fatalf("paintSurface clobbered CopperSpecular virtual cursor background")
	}

	box := solidBox("line1\nline2", theme.HexTitaniumDark, theme.HexCopperLineStrong, 32, 1)
	if !strings.Contains(box, "┌") || !strings.Contains(box, "└") {
		t.Fatalf("solidBox missing architectural borders")
	}
	acc := leftAccent("row1\nrow2", theme.HexVraxterBlockBg, theme.HexCopperSpecular, 28)
	if !strings.Contains(acc, "┃") {
		t.Fatalf("leftAccent missing vertical accent rail")
	}
	if bar := quotaBar(0.5, 4); lipgloss.Width(bar) != 4 || bar != "██░░" {
		t.Fatalf("quotaBar(0.5, 4) = %q (width=%d)", bar, lipgloss.Width(bar))
	}
	if bar0 := quotaBar(0, 4); bar0 != "░░░░" {
		t.Fatalf("quotaBar(0) = %q", bar0)
	}
	if bar1 := quotaBar(1, 4); bar1 != "████" {
		t.Fatalf("quotaBar(1) = %q", bar1)
	}
	if sb := renderScrollbar(5, 0.5, 50, 10); len(strings.Split(sb, "\n")) != 5 {
		t.Fatalf("renderScrollbar expected 5 rows")
	}
	if sbFlat := renderScrollbar(4, 0, 4, 10); len(strings.Split(sbFlat, "\n")) != 4 {
		t.Fatalf("flat renderScrollbar expected 4 rows")
	}

	md := "# Compliance Report\n\nChecked `tls-cert-audit`.\n\n```go\npackage main\nfunc main() { _ = 42 }\n```\n"
	rendered := stripANSI(renderMarkdown(md, 64))
	for _, want := range []string{"Compliance Report", "go", "2 lines", "[COPY]", "package"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("renderMarkdown missing %q in:\n%s", want, rendered)
		}
	}
}

func TestWorkstationProportionsHeroInspectorAndAutocomplete(t *testing.T) {
	t.Parallel()
	srv := &fakeWorkstationServer{auditValid: true}
	cli := newFakeClient(t, srv)

	m := NewModel(context.Background(), cli, Options{
		Client:       cli,
		OperatorName: "Diego",
	})
	_ = m.Init()

	// Resize wide terminal (Hero visible)
	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = u.(Model)
	if !m.showHero() {
		t.Fatal("expected Hero visible on tall terminal (38 rows)")
	}

	// Execute real snapshot RPC against bufconn server
	snapMsg := fetchSnapshotCmd(context.Background(), cli)()
	u, _ = m.Update(snapMsg)
	m = u.(Model)

	v := m.View()
	plain := stripANSI(v.Content)
	if !v.AltScreen || v.MouseMode != tea.MouseModeCellMotion || v.WindowTitle != "Vraxter Workstation // v1.3" {
		t.Fatalf("unexpected tea.View config: alt=%v mouse=%v title=%q", v.AltScreen, v.MouseMode, v.WindowTitle)
	}
	for _, want := range []string{"VRAXTER WORKSTATION", "AIRGAP: STRICT", "Welcome back, Diego!", "Ledger: #21", "Sovereign Execution-Trust Kernel"} {
		if !strings.Contains(plain, want) {
			t.Errorf("initial View missing %q", want)
		}
	}

	// Compact terminal auto-collapses Hero
	u, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 22})
	m = u.(Model)
	if m.showHero() {
		t.Fatal("expected Hero auto-collapsed on compact height 22")
	}
	// Ctrl+H explicitly pins Hero back open, then restore tall height for Inspector layout checks
	u, _ = m.Update(tea.KeyPressMsg{Code: 'h', Mod: tea.ModCtrl})
	m = u.(Model)
	if !m.showHero() {
		t.Fatal("expected Ctrl+H to reopen Hero")
	}
	u, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 44})
	m = u.(Model)

	// Toggle Inspector with Ctrl+B and verify ~35% right pane proportion
	u, _ = m.Update(tea.KeyPressMsg{Code: 'b', Mod: tea.ModCtrl})
	m = u.(Model)
	leftW, rightW := m.paneWidths(120)
	if !m.inspectorOpen || rightW < 40 || rightW > 45 || leftW+rightW+1 != 120 {
		t.Fatalf("unexpected inspector split for width 120: left=%d right=%d", leftW, rightW)
	}

	// Switch tabs via keys 1, 2, 3, Tab and mouse click
	for _, k := range []tea.KeyPressMsg{
		{Code: '2', Text: "2"},
		{Code: '3', Text: "3"},
		{Code: '1', Text: "1"},
		{Code: tea.KeyTab},
	} {
		u, _ = m.Update(k)
		m = u.(Model)
	}
	vRoom := stripANSI(m.View().Content)
	if !strings.Contains(vRoom, "COLLABORATIVE ROOM") || !strings.Contains(vRoom, "local-admin") {
		t.Errorf("ROOM tab missing expected participant/RBAC details:\n%s", vRoom)
	}
	// Exact 1-column mouse click hit-testing on all 3 borderless elevated Inspector tabs at 120x38 AND maximized 220x55
	for _, size := range [][2]int{{120, 38}, {220, 55}} {
		u, _ = m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		m = u.(Model)
		inspX, inspY, inspW, _ := m.inspectorBounds()
		ranges := inspectorTabRanges(inspX, max(inspW-2, 20))
		tabY := inspY
		for idx, wantTab := range []inspectorTab{tabTopo, tabRoom, tabSysQuota} {
			midX := (ranges[idx][0] + ranges[idx][1]) / 2
			u, _ = m.Update(tea.MouseClickMsg{X: midX, Y: tabY, Button: tea.MouseLeft})
			m = u.(Model)
			if m.inspectorTab != wantTab {
				t.Errorf("size %dx%d click at (%d,%d) expected tab %v, got %v (ranges=%v)", size[0], size[1], midX, tabY, wantTab, m.inspectorTab, ranges)
			}
		}
	}
	// Restore 120x38 for remaining assertions
	u, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = u.(Model)
	if m.inspectorTab != tabSysQuota || !strings.Contains(stripANSI(m.View().Content), "TOKEN WINDOW BUDGET") {
		t.Errorf("mouse click did not focus SYS & QUOTA tab (tab=%v)", m.inspectorTab)
	}
	// Esc returns focus from Inspector to Composer, Tab returns to Inspector
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = u.(Model)
	if m.focus != focusComposer {
		t.Fatalf("expected Esc to return focus to composer, got %s", m.focus)
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m = u.(Model)
	if m.focus != focusInspector {
		t.Fatalf("expected Tab to focus open inspector, got %s", m.focus)
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = u.(Model)

	// Autocomplete for / and @
	if got := filterAutocomplete("/pla"); len(got) != 2 || got[0].Token != "/plan" || got[1].Token != "/playbooks" {
		t.Fatalf("filterAutocomplete(/pla) = %+v", got)
	}
	if got := filterAutocomplete("/plan"); len(got) != 1 || got[0].Token != "/plan" {
		t.Fatalf("filterAutocomplete(/plan) = %+v", got)
	}
	if got := filterAutocomplete("/play"); len(got) != 1 || got[0].Token != "/playbooks" {
		t.Fatalf("filterAutocomplete(/play) = %+v", got)
	}
	if got := filterAutocomplete("check @comp"); len(got) != 1 || got[0].Token != "@compliance" {
		t.Fatalf("filterAutocomplete(@comp) = %+v", got)
	}
	if applied := applyAutocomplete("check @comp", autocompleteItem{Insert: "@compliance "}); applied != "check @compliance " {
		t.Fatalf("applyAutocomplete = %q", applied)
	}

	// Simulate typing '/' in composer -> triggers Autocomplete Overlay in View
	m.composer.SetValue("/")
	m.acItems = filterAutocomplete("/")
	acView := stripANSI(m.View().Content)
	if !strings.Contains(acView, "AUTOCOMPLETE OVERLAY") || !strings.Contains(acView, "[SELECTED ENTER]") {
		t.Errorf("expected Autocomplete Overlay to render with [SELECTED ENTER]")
	}
	// Down, Up, Tab, Enter on /help, and Esc autocomplete keys
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = u.(Model)
	if len(m.entries) == 0 {
		t.Fatalf("expected Enter on /help autocomplete to dispatch /help")
	}
	m.composer.SetValue("/p")
	m.acItems = filterAutocomplete("/p")
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = u.(Model)
	if len(m.acItems) != 0 {
		t.Fatalf("expected Esc to dismiss autocomplete")
	}
}

func TestSlashCommandsConverseStreamHITLAndDecisionBridge(t *testing.T) {
	t.Parallel()
	srv := &fakeWorkstationServer{
		auditValid: true,
		pendingTickets: []*vraxterv1.ApprovalTicket{{
			ApprovalId:  "apr-99",
			Nonce:       "nonce-xyz",
			ActionHash:  "sha256:abcdef123456",
			RequestedBy: "operator-1",
			Proposal:    &vraxterv1.ActionProposal{Target: "tls-cert-audit", Rationale: "HITL policy check"},
		}},
	}
	cli := newFakeClient(t, srv)
	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 46})
	m = u.(Model)
	// Collapse hero so viewport has plenty of vertical space for cards
	u, _ = m.Update(tea.KeyPressMsg{Code: 'h', Mod: tea.ModCtrl})
	m = u.(Model)

	// 1. Snapshot brings in pending ApprovalTicket -> opens HITL Card + Decision Bridge
	u, _ = m.Update(fetchSnapshotCmd(context.Background(), cli)())
	m = u.(Model)
	if m.activeHITL == nil || m.focus != focusDecision {
		t.Fatalf("expected active HITL ticket from snapshot")
	}
	hitlView := stripANSI(m.View().Content)
	for _, want := range []string{"MANUAL EXECUTION APPROVAL REQUIRED", "AWAITING APPROVAL", "[+] ACCEPT", "[x] DENY [ESC]"} {
		if !strings.Contains(hitlView, want) {
			t.Errorf("HITL view missing %q", want)
		}
	}
	if m.decisionIdx != decisionReject {
		t.Fatalf("expected fail-safe HITL default decisionReject, got %v", m.decisionIdx)
	}

	// Navigate right -> left -> mouse click AMEND -> Esc amend -> keyboard AMEND + submit
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	m = u.(Model)
	u, _ = m.Update(tea.MouseClickMsg{X: 70, Y: m.height - 2, Button: tea.MouseLeft})
	m = u.(Model)
	if !m.amending || !strings.Contains(stripANSI(m.View().Content), "> FEEDBACK:") {
		t.Fatalf("expected AMEND feedback sub-input")
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: 'o', Text: "ok"})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = u.(Model)
	u, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = u.(Model)
	if cmd == nil {
		t.Fatal("expected resolveApprovalCmd after submitting amend")
	}
	u, _ = m.Update(cmd())
	m = u.(Model)
	if m.activeHITL != nil {
		t.Fatalf("expected activeHITL cleared after resolution")
	}

	// 2. Native slash commands: /help, /audit, /audit query, /skills, /playbooks, /topo, /new, /promote, /session, /artifacts, /unknown
	for _, cmdText := range []string{"/help", "/audit", "/audit query skill_loaded", "/skills", "/playbooks tls", "/topo edge-gw-01", "/new Incident Room", "/promote TLS Incident", "/session", "/session sess-001", "/artifacts", "/unknown"} {
		cmd = m.dispatchInput(cmdText)
		if cmd != nil {
			u, _ = m.Update(cmd())
			m = u.(Model)
		}
	}
	if m.blastResult == nil || len(m.blastResult.Nodes) != 2 {
		t.Fatalf("expected /topo to populate BlastRadiusResult")
	}
	topoView := stripANSI(m.View().Content)
	if !strings.Contains(topoView, "DRIFTED") || !strings.Contains(topoView, "HEALTHY") {
		t.Errorf("expected TOPO inspector to render HEALTHY and DRIFTED assets")
	}

	// 3. /plan <task> -> ConverseStream in plan_first -> Strategy Card -> PlanGate Decision Bridge -> Approve via mouse click
	cmd = m.dispatchInput("/plan audit loopback tls")
	if cmd == nil || !m.streaming {
		t.Fatalf("expected streaming ConverseStream on /plan")
	}
	drainStream(t, &m, startConverseStreamCmd(context.Background(), cli, &vraxterv1.ConverseRequest{
		SessionId: "sess-001", Message: "audit loopback tls", PlanMode: "plan_first",
	}, m.streamID))
	if m.activeHITL == nil || !m.activeHITL.IsPlan {
		t.Fatalf("expected pending ExecutionPlan HITL after plan_first stream")
	}
	planView := stripANSI(m.View().Content)
	if !strings.Contains(planView, "EXECUTION PLAN") || !strings.Contains(planView, "PLANGATE") {
		t.Errorf("expected Execution Plan panel in view:\n%s", planView)
	}
	if strings.Count(planView, "EXECUTION PLAN") != 1 {
		t.Errorf("expected single deduplicated Execution Plan panel, found %d", strings.Count(planView, "EXECUTION PLAN"))
	}

	// Approve plan via mouse click on ACCEPT button -> runs ResolvePlan stream
	u, _ = m.Update(tea.MouseClickMsg{X: 10, Y: m.height - 2, Button: tea.MouseLeft})
	m = u.(Model)
	drainStream(t, &m, startResolvePlanCmd(context.Background(), cli, "sess-001", "plan-vrx-01", true, m.streamID))
	if m.streaming || m.activeHITL != nil {
		t.Fatalf("expected plan stream to finish cleanly")
	}

	// 4. Standard prompt -> Pre-Flight WASM split card + Markdown + Forensic Receipt
	_ = m.dispatchInput("check tls certs")
	drainStream(t, &m, startConverseStreamCmd(context.Background(), cli, &vraxterv1.ConverseRequest{
		SessionId: "sess-001", Message: "check tls certs", PlanMode: "auto",
	}, m.streamID))
	fullView := stripANSI(m.View().Content)
	for _, want := range []string{"WASM PRE-FLIGHT", "Ed25519 VERIFIED", "Audit Complete", "[COPY]", "tls-audit.json", "· Ed25519"} {
		if !strings.Contains(fullView, want) {
			t.Errorf("expected post-converse view to contain %q in:\n%s", want, fullView)
		}
	}
	if c := m.dispatchInput("/artifacts"); c != nil {
		t.Errorf("expected /artifacts to render synchronously")
	}
	// Clicking the rendered [COPY] code pill copies the snippet directly to clipboard
	if len(m.codeCopyTargets) == 0 {
		t.Fatalf("expected indexed codeCopyTarget for rendered JSON snippet")
	}
	tgt := m.codeCopyTargets[len(m.codeCopyTargets)-1]
	clickX := outerGutter(max(m.width, 48)) + (tgt.x0+tgt.x1)/2
	clickY := m.workspaceOriginY() + (tgt.row - m.viewport.YOffset())
	u, copyCodeCmd := m.Update(tea.MouseClickMsg{X: clickX, Y: clickY, Button: tea.MouseLeft})
	m = u.(Model)
	if copyCodeCmd == nil || !m.sel.isEmpty() {
		t.Errorf("clicking code [COPY] pill at (%d,%d) should trigger clipboard copy without starting selection (cmd=%v, selEmpty=%v)", clickX, clickY, copyCodeCmd != nil, m.sel.isEmpty())
	}

	// 5. InspectSkill RPC + Telemetry stream + spring animations + mouse wheel + PgUp/PgDn + Shift+Enter newline + refreshTick + /clear + /quit
	u, _ = m.Update(inspectSkillCmd(context.Background(), cli, "tls-cert-audit")())
	m = u.(Model)
	telReady := startTelemetryCmd(context.Background(), cli)().(telemetryStreamReadyMsg)
	u, telNext := m.Update(telReady)
	m = u.(Model)
	u, _ = m.Update(telNext())
	m = u.(Model)
	if m.metrics.TokensUsed != 8400 || m.metrics.FastQueueDepth != 4 {
		t.Fatalf("telemetry details not applied: %+v", m.metrics)
	}
	u, _ = m.Update(refreshTickMsg(time.Now()))
	m = u.(Model)
	u, _ = m.Update(animTickMsg(time.Now()))
	m = u.(Model)
	u, _ = m.Update(spinner.TickMsg{})
	m = u.(Model)
	u, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelUp})
	m = u.(Model)
	u, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgUp})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: 'j', Mod: tea.ModCtrl})
	m = u.(Model)
	if m.composer.LineCount() < 2 {
		t.Fatalf("expected Ctrl+J to insert newline and grow composer")
	}

	// Clear & Quit via /quit and Ctrl+C
	_ = m.dispatchInput("/clear")
	if len(m.entries) != 0 {
		t.Fatalf("expected /clear to empty entries")
	}
	_, ctrlCCmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if ctrlCCmd == nil {
		t.Fatal("expected tea.Quit on Ctrl+C")
	}
	quitCmd := m.dispatchInput("/quit")
	if quitCmd == nil {
		t.Fatal("expected tea.Quit on /quit")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on /quit")
	}
}

func TestNegativePathsAndErrorSurfaces(t *testing.T) {
	t.Parallel()
	srv := &fakeWorkstationServer{
		auditValid:  false,
		converseErr: status.Error(codes.PermissionDenied, "policy denied"),
		blastErr:    status.Error(codes.NotFound, "no topology"),
	}
	cli := newFakeClient(t, srv)
	m := NewModel(context.Background(), cli, Options{Client: cli})

	// Nil client commands return graceful errors
	if msg := fetchSnapshotCmd(context.Background(), nil)().(snapshotMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client snapshot expected ErrUnavailable")
	}
	if msg := verifyAuditCmd(context.Background(), nil)().(auditVerifiedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client verifyAudit expected ErrUnavailable")
	}
	if msg := queryBlastRadiusCmd(context.Background(), nil, "n1", 2)().(blastRadiusMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client blast expected ErrUnavailable")
	}
	if msg := createSessionCmd(context.Background(), nil, "x")().(sessionLoadedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client createSession expected ErrUnavailable")
	}
	if msg := loadSessionCmd(context.Background(), nil, "x")().(sessionLoadedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client loadSession expected ErrUnavailable")
	}
	if msg := resolveApprovalCmd(context.Background(), nil, "a", "n", "approve", "")().(approvalResolvedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client resolveApproval expected ErrUnavailable")
	}
	if msg := inspectSkillCmd(context.Background(), nil, "s")().(skillInspectedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client inspectSkill expected ErrUnavailable")
	}
	if msg := listSkillsCmd(context.Background(), nil)().(skillsListedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client listSkills expected ErrUnavailable")
	}
	if msg := searchPlaybooksCmd(context.Background(), nil, "tls", 5)().(playbooksSearchedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client searchPlaybooks expected ErrUnavailable")
	}
	if msg := promoteSessionCmd(context.Background(), nil, "s1", "t")().(playbookSavedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client promoteSession expected ErrUnavailable")
	}
	if msg := queryAuditCmd(context.Background(), nil, "", 5)().(auditQueriedMsg); !errors.Is(msg.err, rpc.ErrUnavailable) {
		t.Fatalf("nil client queryAudit expected ErrUnavailable")
	}
	// Empty / error branches on ops handlers
	m.handleSkillsListed(skillsListedMsg{err: rpc.ErrPermissionDenied})
	m.handleSkillsListed(skillsListedMsg{})
	m.handlePlaybooksSearched(playbooksSearchedMsg{err: rpc.ErrUnavailable})
	m.handlePlaybooksSearched(playbooksSearchedMsg{query: "none"})
	m.handlePlaybookSaved(playbookSavedMsg{err: rpc.ErrFailedPrecondition})
	m.handleAuditQueried(auditQueriedMsg{err: rpc.ErrPermissionDenied})
	m.handleAuditQueried(auditQueriedMsg{})
	_ = m.dispatchInput("/promote")

	// Render specialist block + notice severities + error paths
	m.appendEntry(feedEntry{
		Kind:      entrySpecialist,
		Author:    "sentinel",
		Timestamp: time.Now(),
		Body:      "Found drifted edge node.",
		Receipt:   &forensicReceipt{Tokens: 120, LatencyMS: 45, Skills: 1, LedgerSeq: 9},
	})
	m.handleBlastRadius(blastRadiusMsg{err: rpc.ErrNotFound})
	m.handleAuditVerified(auditVerifiedMsg{err: rpc.ErrPermissionDenied})
	m.handleSessionLoaded(sessionLoadedMsg{err: rpc.ErrNotFound})
	m.handleApprovalResolved(approvalResolvedMsg{err: rpc.ErrFailedPrecondition})
	m.handleSkillInspected(skillInspectedMsg{skill: &vraxterv1.SkillInfo{Name: "tls-cert-audit", Version: "1.0.0", TrustTier: "corporate", WasmSha256: "abc123"}})
	m.inspectorOpen = true
	m.inspectorTab = tabTopo
	if !strings.Contains(m.View().Content, "Blast-radius query unavailable") {
		t.Errorf("expected blast radius error state in TOPO tab")
	}
	// /approve with no active HITL produces warning notice
	_ = m.dispatchInput("/approve")
	_ = m.dispatchInput("/plan")
	// Formatters edge coverage
	if formatTransportLabel(nil, 40) != "DISCONNECTED" {
		t.Errorf("expected DISCONNECTED for nil client")
	}
	if formatBytes(2<<20) != "2.00 MiB" || formatBytes(4<<10) != "4.0 KiB" || formatBytes(99) != "99 B" {
		t.Errorf("unexpected formatBytes output")
	}
	if _, fg, _ := isolationBadge("LOCAL_LAN"); fg != theme.HexSapphireBright {
		t.Errorf("expected sapphire for LOCAL_LAN")
	}
	if _, fg, _ := isolationBadge("HYBRID"); fg != theme.HexLedAmber {
		t.Errorf("expected amber for HYBRID")
	}
}

func TestComposerTypingVirtualCursorAndZeroBrokenGlyphs(t *testing.T) {
	t.Parallel()
	srv := &fakeWorkstationServer{auditValid: true}
	cli := newFakeClient(t, srv)

	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	if !m.composer.Focused() {
		t.Fatal("composer must be focused immediately from NewModel")
	}
	if m.composer.VirtualCursor() {
		t.Fatal("composer must use Bubble Tea v2 native hardware cursor to avoid white block on maximize")
	}

	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = u.(Model)
	u, _ = m.Update(fetchSnapshotCmd(context.Background(), cli)())
	m = u.(Model)

	// Send real keystrokes "hello" one rune at a time through Model.Update
	for _, r := range "hello" {
		u, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = u.(Model)
	}
	if got := m.composer.Value(); got != "hello" {
		t.Fatalf("composer.Value() = %q, want %q", got, "hello")
	}

	rawView := m.View().Content
	plainView := stripANSI(rawView)

	// Verify typed text, empty-viewport Telemetry Quick Launch card, Eclipse Singularity sigil & essential rail
	for _, want := range []string{
		"hello",
		"> ",
		"═(●)═",
		"─●─ WORKSTATION TELEMETRY & QUICK LAUNCH",
		"KERNEL STATE",
		"OPERATIVE COMMANDS",
		"^B INSPECTOR",
	} {
		if !strings.Contains(plainView, want) {
			t.Errorf("View missing expected content %q", want)
		}
	}

	// Verify Bubble Tea v2 native hardware bar cursor (no white virtual block on maximize)
	v := m.View()
	if v.Cursor == nil || v.Cursor.Shape != tea.CursorBar || v.Cursor.X <= 0 || v.Cursor.Y <= 0 {
		t.Errorf("expected active native tea.CursorBar at composer caret, got %+v", v.Cursor)
	}

	// Verify live drag-selection highlights text and extracts clean clipboard text + F2 toggle
	vpY := m.workspaceOriginY() + 2
	u, _ = m.Update(tea.MouseClickMsg{X: 4, Y: vpY, Button: tea.MouseLeft})
	m = u.(Model)
	u, _ = m.Update(tea.MouseMotionMsg{X: 36, Y: vpY + 1, Button: tea.MouseLeft})
	m = u.(Model)
	if m.sel.isEmpty() || !strings.Contains(m.View().Content, bgSeq(theme.HexCopperDeep)) {
		t.Errorf("expected live drag-selection highlight in viewport")
	}
	u, relCmd := m.Update(tea.MouseReleaseMsg{X: 36, Y: vpY + 1, Button: tea.MouseLeft})
	m = u.(Model)
	if relCmd == nil {
		t.Errorf("expected clipboard copy command on mouse drag release")
	}
	// F2 toggles native terminal MouseModeNone cleanly
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyF2})
	m = u.(Model)
	if m.View().MouseMode != tea.MouseModeNone {
		t.Errorf("expected F2 to switch to tea.MouseModeNone for native terminal selection")
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyF2})
	m = u.(Model)
	if m.View().MouseMode != tea.MouseModeCellMotion {
		t.Errorf("expected second F2 to restore tea.MouseModeCellMotion")
	}

	// Verify keyboard & mouse text selection inside the Input composer (Ctrl+A, Ctrl+C copy without quitting)
	u, _ = m.Update(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	m = u.(Model)
	if m.inputSel.isEmpty() || m.inputSel.selectedText(m.composer.Value()) != "hello" {
		t.Errorf("expected Ctrl+A to select full composer text 'hello', got %q", m.inputSel.selectedText(m.composer.Value()))
	}
	if !strings.Contains(m.View().Content, bgSeq(theme.HexCopperDeep)) {
		t.Errorf("expected CopperDeep selection highlight inside composer")
	}
	u, copyCmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	m = u.(Model)
	if m.quitting || copyCmd == nil {
		t.Errorf("expected Ctrl+C with active input selection to copy instead of quitting (quitting=%v)", m.quitting)
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = u.(Model)
	if m.composer.Value() != "" {
		t.Errorf("expected Backspace on selected input text to clear composer, got %q", m.composer.Value())
	}

	// Strictly zero Windows Terminal [?]-prone glyphs (❯, ↵, ▱, ▰, ↳, ✓, ▸, ▪, ◆, or Braille)
	for _, r := range plainView {
		if strings.ContainsRune("❯↵▱▰↳✓▸▪◆", r) || (r >= 0x2800 && r <= 0x28FF) {
			t.Errorf("View contains forbidden Windows-broken glyph %q (U+%04X)", r, r)
		}
	}
	// Strictly never overflow viewport width (prevents line-wrap distortion in Windows Terminal)
	for idx, ln := range strings.Split(plainView, "\n") {
		if w := lipgloss.Width(ln); w > 120 {
			t.Errorf("line %d overflowed viewport width: %d > 120 (%q)", idx+1, w, ln)
		}
	}
}

func drainStream(t *testing.T, m *Model, startCmd tea.Cmd) {
	t.Helper()
	msg := startCmd()
	u, next := m.Update(msg)
	*m = u.(Model)
	for steps := 0; steps < 20 && next != nil; steps++ {
		sub := next()
		u, next = m.Update(sub)
		*m = u.(Model)
		if _, done := sub.(converseDoneMsg); done {
			break
		}
	}
}

func TestSelectionCopyAndInputEditingCoverage(t *testing.T) {
	t.Parallel()
	srv := &fakeWorkstationServer{auditValid: true}
	cli := newFakeClient(t, srv)

	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = u.(Model)

	// 1. Ctrl+Y on empty feed shows toast without panic
	u, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Mod: tea.ModCtrl})
	m = u.(Model)
	if cmd != nil || m.activeCopyToast() == "" {
		t.Fatalf("expected empty-feed Ctrl+Y toast")
	}

	// 2. Append assistant reply with fenced code and test /copy, /copy code, Ctrl+Y, and clipboardCopiedMsg
	m.appendEntry(feedEntry{
		Kind:      entrySupervisor,
		Author:    "supervisor",
		Timestamp: time.Now(),
		Body:      "Summary line.\n\n```yaml\nmode: airgap\n```",
	})
	if got := m.latestAssistantText(false); !strings.Contains(got, "Summary line.") {
		t.Fatalf("latestAssistantText(false) = %q", got)
	}
	if got := m.latestAssistantText(true); got != "mode: airgap" {
		t.Fatalf("latestAssistantText(true) = %q", got)
	}
	if c := m.dispatchInput("/copy"); c == nil {
		t.Fatalf("expected /copy to return clipboard cmd")
	}
	if c := m.dispatchInput("/copy code"); c == nil {
		t.Fatalf("expected /copy code to return clipboard cmd")
	}
	u, ctrlYCmd := m.Update(tea.KeyPressMsg{Code: 'y', Mod: tea.ModCtrl})
	m = u.(Model)
	if ctrlYCmd == nil {
		t.Fatalf("expected Ctrl+Y to return clipboard cmd")
	}
	u, _ = m.Update(clipboardCopiedMsg{chars: 12})
	m = u.(Model)
	if !strings.Contains(m.activeCopyToast(), "Copied 12 chars") || !strings.Contains(stripANSI(m.View().Content), "Copied 12 chars") {
		t.Fatalf("expected emerald copy toast in rail, got %q", m.activeCopyToast())
	}
	u, _ = m.Update(clipboardCopiedMsg{chars: 7, err: errors.New("headless")})
	m = u.(Model)
	if !strings.Contains(m.activeCopyToast(), "OSC52") {
		t.Fatalf("expected OSC52 fallback toast, got %q", m.activeCopyToast())
	}

	// 3. Input selection via Shift+Arrows/Home/End, typing replacement, Ctrl+X, Esc/Left/Right, and mouse drag
	m.composer.SetValue("alpha beta")
	setComposerCaret(&m.composer, 5)
	for _, msg := range []tea.KeyPressMsg{
		{Code: tea.KeyRight, Mod: tea.ModShift},
		{Code: tea.KeyRight, Mod: tea.ModShift},
		{Code: tea.KeyLeft, Mod: tea.ModShift},
		{Code: tea.KeyEnd, Mod: tea.ModShift},
		{Code: tea.KeyHome, Mod: tea.ModShift},
	} {
		u, _ = m.Update(msg)
		m = u.(Model)
	}
	if m.inputSel.isEmpty() {
		t.Fatalf("expected active input selection after Shift+Home")
	}
	// Right clears selection and jumps to end; Esc clears selection; typing replaces selection; Ctrl+X cuts
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	m = u.(Model)
	if !m.inputSel.isEmpty() {
		t.Fatalf("expected Right arrow to collapse selection")
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = u.(Model)
	if !m.inputSel.isEmpty() {
		t.Fatalf("expected Esc to clear input selection")
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	m = u.(Model)
	u, _ = m.Update(tea.KeyPressMsg{Code: 'z', Text: "zeta"})
	m = u.(Model)
	if m.composer.Value() != "zeta" {
		t.Fatalf("expected typing over selection to replace with 'zeta', got %q", m.composer.Value())
	}
	u, _ = m.Update(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	m = u.(Model)
	u, cutCmd := m.Update(tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	m = u.(Model)
	if cutCmd == nil || m.composer.Value() != "" {
		t.Fatalf("expected Ctrl+X to cut selection and return copy cmd")
	}

	// 4. Mouse click + drag + release inside composer input shelf
	m.composer.SetValue("line one\nline two")
	m.syncLayout()
	inY := m.height - 3
	u, _ = m.Update(tea.MouseClickMsg{X: 8, Y: inY, Button: tea.MouseLeft})
	m = u.(Model)
	u, _ = m.Update(tea.MouseMotionMsg{X: 15, Y: inY, Button: tea.MouseLeft})
	m = u.(Model)
	u, _ = m.Update(tea.MouseReleaseMsg{X: 15, Y: inY, Button: tea.MouseLeft})
	m = u.(Model)
	if m.inputSel.isEmpty() {
		t.Fatalf("expected non-empty inputSel after dragging inside composer")
	}
	// Empty click+release in viewport clears selection cleanly
	vpY := m.workspaceOriginY() + 1
	u, _ = m.Update(tea.MouseClickMsg{X: 4, Y: vpY, Button: tea.MouseLeft})
	m = u.(Model)
	u, _ = m.Update(tea.MouseReleaseMsg{X: 4, Y: vpY, Button: tea.MouseLeft})
	m = u.(Model)
	if !m.sel.isEmpty() {
		t.Fatalf("expected zero-width click in viewport to clear selection")
	}
	// Reverse selection order check & clampInt bounds check
	rev := textSelection{active: true, anchor: textPos{row: 2, col: 5}, end: textPos{row: 1, col: 2}}
	s, f := rev.ordered()
	if s.row != 1 || f.row != 2 || clampInt(-5, 0, 10) != 0 || clampInt(99, 0, 10) != 10 {
		t.Fatalf("unexpected ordered/clampInt results")
	}
	revIn := inputSelection{active: true, anchor: 6, end: 2}
	if a, b := revIn.ordered(); a != 2 || b != 6 {
		t.Fatalf("unexpected inputSelection.ordered: %d,%d", a, b)
	}
}
