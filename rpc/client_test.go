package rpc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
)

type fakeDaemon struct {
	vraxterv1.UnimplementedConfigServiceServer
	vraxterv1.UnimplementedEventServiceServer
	vraxterv1.UnimplementedApprovalServiceServer
	vraxterv1.UnimplementedSkillServiceServer
	vraxterv1.UnimplementedAuditServiceServer
	vraxterv1.UnimplementedSessionServiceServer
	vraxterv1.UnimplementedTopologyServiceServer
	vraxterv1.UnimplementedPlaybookServiceServer

	mu              sync.Mutex
	seenMetadata    []metadata.MD
	topoErr         error
	telemetryCalls  atomic.Int32
	telemetryFail   codes.Code
	telemetryFlaky  bool
	forcedHealthErr error
}

func (f *fakeDaemon) recordMD(ctx context.Context) {
	md, _ := metadata.FromIncomingContext(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seenMetadata = append(f.seenMetadata, md.Copy())
}

func (f *fakeDaemon) GetHealth(ctx context.Context, req *vraxterv1.GetHealthRequest) (*vraxterv1.GetHealthResponse, error) {
	f.recordMD(ctx)
	if f.forcedHealthErr != nil {
		return nil, f.forcedHealthErr
	}
	return &vraxterv1.GetHealthResponse{
		Status: &vraxterv1.HealthStatus{
			Running:          true,
			TenantId:         req.GetTenantId(),
			VerticalId:       req.GetVerticalId(),
			AirgapMode:       true,
			AuditValid:       true,
			AuditEntries:     42,
			CognitiveCircuit: "closed",
		},
	}, nil
}

func (f *fakeDaemon) GetConfig(ctx context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.GetConfigResponse{
		TenantId:   req.GetTenantId(),
		VerticalId: req.GetVerticalId(),
		AirgapMode: true,
		ConfigJson: []byte(`{"vertical_id":"vraxter-sentinel"}`),
	}, nil
}

func (f *fakeDaemon) UpdateConfig(ctx context.Context, req *vraxterv1.UpdateConfigRequest) (*vraxterv1.UpdateConfigResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.UpdateConfigResponse{Updated: true, AirgapMode: false}, nil
}

func (f *fakeDaemon) IngestEvent(ctx context.Context, req *vraxterv1.IngestEventRequest) (*vraxterv1.IngestEventResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.IngestEventResponse{
		EventId:  "ev-1",
		Accepted: true,
		Results:  []*vraxterv1.ActionResult{{ProposalId: "p-1", Status: "succeeded", OutputJson: []byte(`{"ok":true}`)}},
	}, nil
}

func (f *fakeDaemon) ListSkills(ctx context.Context, req *vraxterv1.ListSkillsRequest) (*vraxterv1.ListSkillsResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.ListSkillsResponse{
		Skills: []*vraxterv1.SkillInfo{{Name: "tls-cert-audit", Version: "1.0.0", TrustTier: "corporate", WasmSha256: "abc123"}},
	}, nil
}

func (f *fakeDaemon) UpsertSnapshot(ctx context.Context, req *vraxterv1.UpsertSnapshotRequest) (*vraxterv1.UpsertSnapshotResponse, error) {
	f.recordMD(ctx)
	if f.topoErr != nil {
		return nil, f.topoErr
	}
	return &vraxterv1.UpsertSnapshotResponse{
		Delta: &vraxterv1.DriftDelta{TenantId: req.GetTenantId(), VerticalId: req.GetVerticalId(), Added: req.GetNodes()},
	}, nil
}

func (f *fakeDaemon) QueryBlastRadius(ctx context.Context, req *vraxterv1.QueryBlastRadiusRequest) (*vraxterv1.QueryBlastRadiusResponse, error) {
	f.recordMD(ctx)
	if f.topoErr != nil {
		return nil, f.topoErr
	}
	return &vraxterv1.QueryBlastRadiusResponse{
		RootNodeId: req.GetRootNodeId(),
		MaxDepth:   req.GetMaxDepth(),
		Nodes: []*vraxterv1.AssetNode{
			{NodeId: "gw-01", Kind: "gateway", AttributesJson: []byte(`{"name":"edge-gw-01"}`), ExposedPublic: true},
			{NodeId: "db-01", Kind: "database", AttributesJson: []byte(`{"name":"ledger-db"}`), Drifted: true},
		},
		Edges:       []*vraxterv1.AssetEdge{{SrcNodeId: "gw-01", Relation: "routes_to", DstNodeId: "db-01"}},
		DepthByNode: map[string]int32{"gw-01": 0, "db-01": 1},
	}, nil
}

func (f *fakeDaemon) GetNode(ctx context.Context, req *vraxterv1.GetNodeRequest) (*vraxterv1.GetNodeResponse, error) {
	f.recordMD(ctx)
	if f.topoErr != nil {
		return nil, f.topoErr
	}
	return &vraxterv1.GetNodeResponse{
		Node: &vraxterv1.AssetNode{NodeId: req.GetNodeId(), Kind: "gateway", ExposedPublic: true},
	}, nil
}

func (f *fakeDaemon) SavePlaybook(ctx context.Context, req *vraxterv1.SavePlaybookRequest) (*vraxterv1.SavePlaybookResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.SavePlaybookResponse{
		Playbook: &vraxterv1.Playbook{PlaybookId: "pb-1", Title: req.GetTitle(), Tags: req.GetTags(), Resolution: req.GetResolution()},
	}, nil
}

func (f *fakeDaemon) PromoteSession(ctx context.Context, req *vraxterv1.PromoteSessionRequest) (*vraxterv1.PromoteSessionResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.PromoteSessionResponse{
		Playbook: &vraxterv1.Playbook{PlaybookId: "pb-2", SourceSessionId: req.GetSessionId(), Title: req.GetTitle()},
	}, nil
}

func (f *fakeDaemon) SearchPlaybooks(ctx context.Context, req *vraxterv1.SearchPlaybooksRequest) (*vraxterv1.SearchPlaybooksResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.SearchPlaybooksResponse{
		Playbooks: []*vraxterv1.Playbook{{PlaybookId: "pb-1", Title: "TLS Rotation", Tags: []string{"tls"}, Resolution: "Rotate leaf cert"}},
	}, nil
}

func (f *fakeDaemon) SubscribeTelemetry(req *vraxterv1.SubscribeTelemetryRequest, stream vraxterv1.EventService_SubscribeTelemetryServer) error {
	f.recordMD(stream.Context())
	call := f.telemetryCalls.Add(1)
	if f.telemetryFail != codes.OK {
		return status.Error(f.telemetryFail, "stream denied")
	}
	if f.telemetryFlaky && call == 1 {
		return status.Error(codes.Unavailable, "transient disconnect")
	}
	if err := stream.Send(&vraxterv1.SubscribeTelemetryResponse{
		Event: &vraxterv1.TelemetryEvent{
			Id:         "tel-1",
			TenantId:   req.GetTenantId(),
			VerticalId: req.GetVerticalId(),
			Kind:       "ooda.decision",
		},
	}); err != nil {
		return err
	}
	return nil
}

func (f *fakeDaemon) ListPending(ctx context.Context, req *vraxterv1.ListPendingRequest) (*vraxterv1.ListPendingResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.ListPendingResponse{
		Tickets: []*vraxterv1.ApprovalTicket{{ApprovalId: "apr-1", Nonce: "nonce-123", State: "pending"}},
	}, nil
}

func (f *fakeDaemon) GetApproval(ctx context.Context, req *vraxterv1.GetApprovalRequest) (*vraxterv1.GetApprovalResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.GetApprovalResponse{
		Ticket: &vraxterv1.ApprovalTicket{ApprovalId: req.GetApprovalId(), Nonce: "nonce-123", State: "pending"},
	}, nil
}

func (f *fakeDaemon) ResolveApproval(ctx context.Context, req *vraxterv1.ResolveApprovalRequest) (*vraxterv1.ResolveApprovalResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.ResolveApprovalResponse{
		Ticket:       &vraxterv1.ApprovalTicket{ApprovalId: req.GetApprovalId(), State: req.GetDecision()},
		ActionResult: &vraxterv1.ActionResult{ApprovalId: req.GetApprovalId(), Status: "succeeded"},
	}, nil
}

func (f *fakeDaemon) InspectSkill(ctx context.Context, req *vraxterv1.InspectSkillRequest) (*vraxterv1.InspectSkillResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.InspectSkillResponse{
		Skill: &vraxterv1.SkillInfo{Name: req.GetName(), Version: "1.0.0", TrustTier: "corporate"},
	}, nil
}

func (f *fakeDaemon) VerifySkill(ctx context.Context, req *vraxterv1.VerifySkillRequest) (*vraxterv1.VerifySkillResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.VerifySkillResponse{Valid: true, Reason: "ok"}, nil
}

func (f *fakeDaemon) LoadBundle(ctx context.Context, req *vraxterv1.LoadBundleRequest) (*vraxterv1.LoadBundleResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.LoadBundleResponse{
		Skill: &vraxterv1.SkillInfo{Name: "tls-cert-audit", Version: "1.0.0"},
	}, nil
}

func (f *fakeDaemon) QueryAudit(ctx context.Context, req *vraxterv1.QueryAuditRequest) (*vraxterv1.QueryAuditResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.QueryAuditResponse{
		Entries: []*vraxterv1.AuditEntry{{Seq: 1, Kind: req.GetKind(), Summary: "verified"}},
	}, nil
}

func (f *fakeDaemon) VerifyChain(ctx context.Context, req *vraxterv1.VerifyChainRequest) (*vraxterv1.VerifyChainResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.VerifyChainResponse{Valid: true, EntriesChecked: 42, DualSinkConsistent: true}, nil
}

func (f *fakeDaemon) CreateSession(ctx context.Context, req *vraxterv1.CreateSessionRequest) (*vraxterv1.CreateSessionResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.CreateSessionResponse{
		Session: &vraxterv1.Session{SessionId: "sess-1", Title: req.GetTitle(), Status: "open"},
	}, nil
}

func (f *fakeDaemon) ListSessions(ctx context.Context, req *vraxterv1.ListSessionsRequest) (*vraxterv1.ListSessionsResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.ListSessionsResponse{
		Sessions: []*vraxterv1.Session{{SessionId: "sess-1", Status: "open"}},
	}, nil
}

func (f *fakeDaemon) GetSession(ctx context.Context, req *vraxterv1.GetSessionRequest) (*vraxterv1.GetSessionResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.GetSessionResponse{
		Session: &vraxterv1.Session{SessionId: req.GetSessionId(), Status: "open"},
	}, nil
}

func (f *fakeDaemon) CloseSession(ctx context.Context, req *vraxterv1.CloseSessionRequest) (*vraxterv1.CloseSessionResponse, error) {
	f.recordMD(ctx)
	return &vraxterv1.CloseSessionResponse{
		Session: &vraxterv1.Session{SessionId: req.GetSessionId(), Status: "closed"},
	}, nil
}

func (f *fakeDaemon) ConverseStream(req *vraxterv1.ConverseRequest, stream vraxterv1.SessionService_ConverseStreamServer) error {
	f.recordMD(stream.Context())
	stages := []*vraxterv1.ConverseProgressEvent{
		{SessionId: req.GetSessionId(), Stage: "resolving_intent", Detail: "parsing request"},
		{SessionId: req.GetSessionId(), Stage: "step_started", StepIndex: 1, TotalSteps: 1, Target: "tls-cert-audit"},
		{
			SessionId: req.GetSessionId(),
			Stage:     "completed",
			FinalResponse: &vraxterv1.ConverseResponse{
				SessionId:        req.GetSessionId(),
				AssistantMessage: "TLS audit complete",
			},
		},
	}
	for _, ev := range stages {
		if err := stream.Send(ev); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeDaemon) ResolvePlan(req *vraxterv1.ResolvePlanRequest, stream vraxterv1.SessionService_ResolvePlanServer) error {
	f.recordMD(stream.Context())
	return stream.Send(&vraxterv1.ConverseProgressEvent{
		SessionId: req.GetSessionId(),
		Stage:     "completed",
		FinalResponse: &vraxterv1.ConverseResponse{
			SessionId:        req.GetSessionId(),
			AssistantMessage: "plan resolved",
		},
	})
}

func registerAllServices(srv *grpc.Server, d *fakeDaemon) {
	vraxterv1.RegisterConfigServiceServer(srv, d)
	vraxterv1.RegisterEventServiceServer(srv, d)
	vraxterv1.RegisterApprovalServiceServer(srv, d)
	vraxterv1.RegisterSkillServiceServer(srv, d)
	vraxterv1.RegisterAuditServiceServer(srv, d)
	vraxterv1.RegisterSessionServiceServer(srv, d)
	vraxterv1.RegisterTopologyServiceServer(srv, d)
	vraxterv1.RegisterPlaybookServiceServer(srv, d)
}

func startBufconnServer(t *testing.T, d *fakeDaemon) *rpc.Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	registerAllServices(srv, d)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	cli, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "bufconn",
		Scope:    rpc.Scope{TenantID: "acme", VerticalID: "vraxter-sentinel"},
		DialContext: func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		},
	})
	if err != nil {
		t.Fatalf("rpc.Dial(bufconn): %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestAllSixServicesAndScopeMetadata(t *testing.T) {
	t.Parallel()
	d := &fakeDaemon{}
	cli := startBufconnServer(t, d)
	ctx := context.Background()

	if cli.Scope().TenantID != "acme" || cli.Transport() != rpc.TransportBufconn || cli.Endpoint() != "bufconn" {
		t.Fatalf("unexpected client metadata: scope=%+v transport=%s endpoint=%s", cli.Scope(), cli.Transport(), cli.Endpoint())
	}

	// 1. ConfigService
	h, err := cli.GetHealth(ctx)
	if err != nil || !h.GetRunning() || h.GetAuditEntries() != 42 {
		t.Fatalf("GetHealth failed: h=%v err=%v", h, err)
	}
	cfgResp, err := cli.GetConfig(ctx)
	if err != nil || !cfgResp.GetAirgapMode() {
		t.Fatalf("GetConfig failed: %v %v", cfgResp, err)
	}
	if _, err := cli.UpdateConfig(ctx, []byte(`{"airgap_mode":false}`)); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	if _, err := cli.UpdateConfig(ctx, nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty UpdateConfig expected ErrInvalidArgument, got %v", err)
	}

	// 2. EventService + QueryBlastRadius
	if _, err := cli.IngestEvent(ctx, &vraxterv1.Event{Kind: "port.open"}, false); err != nil {
		t.Fatalf("IngestEvent failed: %v", err)
	}
	if _, err := cli.IngestEvent(ctx, nil, false); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("nil event expected ErrInvalidArgument, got %v", err)
	}
	br, err := cli.QueryBlastRadius(ctx, "gw-01", 0)
	if err != nil || br.RootNodeID != "gw-01" || len(br.Nodes) != 2 {
		t.Fatalf("QueryBlastRadius failed: br=%+v err=%v", br, err)
	}
	if _, err := cli.QueryBlastRadius(ctx, "  ", 2); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty rootNodeID expected ErrInvalidArgument, got %v", err)
	}

	// 3. ApprovalService
	tickets, err := cli.ListPendingApprovals(ctx)
	if err != nil || len(tickets) != 1 {
		t.Fatalf("ListPendingApprovals failed: %v %v", tickets, err)
	}
	tk, err := cli.GetApproval(ctx, "apr-1")
	if err != nil || tk.GetApprovalId() != "apr-1" {
		t.Fatalf("GetApproval failed: %v %v", tk, err)
	}
	if _, err := cli.GetApproval(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty GetApproval expected ErrInvalidArgument")
	}
	res, err := cli.ResolveApproval(ctx, "apr-1", "nonce-123", "approve", "CHG-1001")
	if err != nil || res.GetTicket().GetState() != "approve" {
		t.Fatalf("ResolveApproval failed: %v %v", res, err)
	}
	if _, err := cli.ResolveApproval(ctx, "apr-1", "nonce-123", "maybe", ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("invalid decision expected ErrInvalidArgument")
	}
	if _, err := cli.ResolveApproval(ctx, "apr-1", "", "approve", ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty nonce expected ErrInvalidArgument")
	}

	// 4. SkillService (including ListSkills)
	skills, err := cli.ListSkills(ctx)
	if err != nil || len(skills) != 1 || skills[0].GetName() != "tls-cert-audit" {
		t.Fatalf("ListSkills failed: %v %v", skills, err)
	}
	sk, err := cli.InspectSkill(ctx, "tls-cert-audit")
	if err != nil || sk.GetName() != "tls-cert-audit" {
		t.Fatalf("InspectSkill failed: %v %v", sk, err)
	}
	if _, err := cli.InspectSkill(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty InspectSkill expected ErrInvalidArgument")
	}
	vr, err := cli.VerifySkill(ctx, []byte(`{}`), []byte{0x00, 0x61})
	if err != nil || !vr.GetValid() {
		t.Fatalf("VerifySkill failed: %v %v", vr, err)
	}
	lb, err := cli.LoadBundle(ctx, []byte(`{}`), []byte{0x00, 0x61})
	if err != nil || lb.GetName() != "tls-cert-audit" {
		t.Fatalf("LoadBundle failed: %v %v", lb, err)
	}

	// 5. AuditService
	entries, err := cli.QueryAudit(ctx, "skill_loaded", 0, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("QueryAudit failed: %v %v", entries, err)
	}
	vc, err := cli.VerifyChain(ctx)
	if err != nil || !vc.GetValid() || !vc.GetDualSinkConsistent() {
		t.Fatalf("VerifyChain failed: %v %v", vc, err)
	}

	// 6. SessionService (unary + streaming)
	sess, err := cli.CreateSession(ctx, "TLS Audit", "corr-1", 50, time.Hour)
	if err != nil || sess.GetSessionId() != "sess-1" {
		t.Fatalf("CreateSession failed: %v %v", sess, err)
	}
	allSess, err := cli.ListSessions(ctx)
	if err != nil || len(allSess) != 1 {
		t.Fatalf("ListSessions failed: %v %v", allSess, err)
	}
	gotSess, err := cli.GetSession(ctx, "sess-1", 10)
	if err != nil || gotSess.GetSessionId() != "sess-1" {
		t.Fatalf("GetSession failed: %v %v", gotSess, err)
	}
	if _, err := cli.GetSession(ctx, "", 10); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty GetSession expected ErrInvalidArgument")
	}
	closedSess, err := cli.CloseSession(ctx, "sess-1")
	if err != nil || closedSess.GetStatus() != "closed" {
		t.Fatalf("CloseSession failed: %v %v", closedSess, err)
	}
	if _, err := cli.CloseSession(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty CloseSession expected ErrInvalidArgument")
	}

	var stages []string
	finalResp, err := cli.ConverseStream(ctx, &vraxterv1.ConverseRequest{
		SessionId: "sess-1",
		Message:   "Audit TLS gateways",
	}, func(ev *vraxterv1.ConverseProgressEvent) error {
		stages = append(stages, ev.GetStage())
		return nil
	})
	if err != nil || finalResp == nil || finalResp.GetAssistantMessage() != "TLS audit complete" || len(stages) != 3 {
		t.Fatalf("ConverseStream failed: stages=%v resp=%v err=%v", stages, finalResp, err)
	}
	if _, err := cli.ConverseStream(ctx, &vraxterv1.ConverseRequest{}, nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty ConverseStream message expected ErrInvalidArgument")
	}

	planResp, err := cli.ResolvePlan(ctx, "sess-1", "plan-1", true, nil)
	if err != nil || planResp == nil || planResp.GetAssistantMessage() != "plan resolved" {
		t.Fatalf("ResolvePlan failed: resp=%v err=%v", planResp, err)
	}
	if _, err := cli.ResolvePlan(ctx, "", "plan-1", true, nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty sessionID ResolvePlan expected ErrInvalidArgument")
	}

	// 7. TopologyService (UpsertSnapshot & GetNode) & 8. PlaybookService
	delta, err := cli.UpsertTopologySnapshot(ctx, []*vraxterv1.AssetNode{{NodeId: "gw-01", Kind: "gateway"}}, nil)
	if err != nil || len(delta.GetAdded()) != 1 {
		t.Fatalf("UpsertTopologySnapshot failed: %v %v", delta, err)
	}
	if _, err := cli.UpsertTopologySnapshot(ctx, nil, nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty UpsertTopologySnapshot expected ErrInvalidArgument")
	}
	node, err := cli.GetTopologyNode(ctx, "gw-01")
	if err != nil || node.ID != "gw-01" {
		t.Fatalf("GetTopologyNode failed: %+v %v", node, err)
	}
	if _, err := cli.GetTopologyNode(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty GetTopologyNode expected ErrInvalidArgument")
	}

	pb, err := cli.SavePlaybook(ctx, "sess-1", "TLS Rotation", "Rotate leaf cert", []string{"tls"})
	if err != nil || pb.GetPlaybookId() != "pb-1" {
		t.Fatalf("SavePlaybook failed: %v %v", pb, err)
	}
	if _, err := cli.SavePlaybook(ctx, "", "", "res", nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty SavePlaybook title expected ErrInvalidArgument")
	}
	prom, err := cli.PromoteSession(ctx, "sess-1", "Promoted TLS", "", []string{"tls"})
	if err != nil || prom.GetPlaybookId() != "pb-2" {
		t.Fatalf("PromoteSession failed: %v %v", prom, err)
	}
	if _, err := cli.PromoteSession(ctx, "", "t", "", nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("empty PromoteSession expected ErrInvalidArgument")
	}
	foundPBs, err := cli.SearchPlaybooks(ctx, "tls", 0)
	if err != nil || len(foundPBs) != 1 {
		t.Fatalf("SearchPlaybooks failed: %v %v", foundPBs, err)
	}

	// Verify x-tenant-id & x-vertical-id were attached to every single recorded RPC.
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seenMetadata) < 15 {
		t.Fatalf("expected >= 15 RPC metadata records, got %d", len(d.seenMetadata))
	}
	for i, md := range d.seenMetadata {
		if got := md.Get(rpc.MetadataTenantID); len(got) != 1 || got[0] != "acme" {
			t.Errorf("RPC #%d missing %s=acme: %v", i, rpc.MetadataTenantID, got)
		}
		if got := md.Get(rpc.MetadataVerticalID); len(got) != 1 || got[0] != "vraxter-sentinel" {
			t.Errorf("RPC #%d missing %s=vraxter-sentinel: %v", i, rpc.MetadataVerticalID, got)
		}
	}
}

func TestBlastRadiusNegativePathsAndRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dNotFound := &fakeDaemon{topoErr: status.Error(codes.NotFound, "node missing")}
	if _, err := startBufconnServer(t, dNotFound).QueryBlastRadius(ctx, "gw-01", 2); !errors.Is(err, rpc.ErrNotFound) {
		t.Fatalf("NotFound expected ErrNotFound, got %v", err)
	}

	dFail := &fakeDaemon{topoErr: status.Error(codes.FailedPrecondition, "-----BEGIN PRIVATE KEY----- leaked")}
	_, err := startBufconnServer(t, dFail).QueryBlastRadius(ctx, "gw-01", 2)
	if !errors.Is(err, rpc.ErrFailedPrecondition) || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("expected redacted ErrFailedPrecondition, got %v", err)
	}

	dNodeErr := &fakeDaemon{topoErr: status.Error(codes.PermissionDenied, "cross-tenant")}
	if _, err := startBufconnServer(t, dNodeErr).GetTopologyNode(ctx, "gw-01"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := startBufconnServer(t, dNodeErr).UpsertTopologySnapshot(ctx, []*vraxterv1.AssetNode{{NodeId: "gw-01"}}, nil); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on upsert, got %v", err)
	}
}

func TestTelemetryResilienceAndCallbacks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Flaky disconnect -> reconnect succeeds on 2nd attempt
	dFlaky := &fakeDaemon{telemetryFlaky: true}
	cli := startBufconnServer(t, dFlaky)
	var received []*vraxterv1.TelemetryEvent
	stopErr := errors.New("stop after first")
	err := cli.SubscribeTelemetry(ctx, rpc.TelemetryStreamOptions{
		Reconnect:      true,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
		MaxRetries:     3,
	}, func(ev *vraxterv1.TelemetryEvent) error {
		received = append(received, ev)
		return stopErr
	})
	if !errors.Is(err, stopErr) || len(received) != 1 || dFlaky.telemetryCalls.Load() != 2 {
		t.Fatalf("expected reconnect + 1 event: err=%v count=%d calls=%d", err, len(received), dFlaky.telemetryCalls.Load())
	}

	// 2. Non-retryable PermissionDenied fails immediately without looping
	dDenied := &fakeDaemon{telemetryFail: codes.PermissionDenied}
	err = startBufconnServer(t, dDenied).SubscribeTelemetry(ctx, rpc.TelemetryStreamOptions{
		Reconnect:      true,
		InitialBackoff: 5 * time.Millisecond,
		MaxRetries:     5,
	}, func(*vraxterv1.TelemetryEvent) error { return nil })
	if !errors.Is(err, rpc.ErrPermissionDenied) || dDenied.telemetryCalls.Load() != 1 {
		t.Fatalf("expected immediate ErrPermissionDenied with 1 attempt: err=%v calls=%d", err, dDenied.telemetryCalls.Load())
	}

	// 3. Exhausting MaxRetries on Unavailable returns ErrUnavailable
	dDown := &fakeDaemon{telemetryFail: codes.Unavailable}
	err = startBufconnServer(t, dDown).SubscribeTelemetry(ctx, rpc.TelemetryStreamOptions{
		Reconnect:      true,
		InitialBackoff: 2 * time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
		MaxRetries:     2,
	}, func(*vraxterv1.TelemetryEvent) error { return nil })
	if !errors.Is(err, rpc.ErrUnavailable) || dDown.telemetryCalls.Load() != 3 {
		t.Fatalf("expected ErrUnavailable after 3 total calls, got err=%v calls=%d", err, dDown.telemetryCalls.Load())
	}

	// 4. Nil callback & clean EOF without reconnect
	dClean := &fakeDaemon{}
	cliClean := startBufconnServer(t, dClean)
	if err := cliClean.SubscribeTelemetry(ctx, rpc.TelemetryStreamOptions{}, nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("nil callback expected ErrInvalidArgument, got %v", err)
	}
	if err := cliClean.SubscribeTelemetry(ctx, rpc.TelemetryStreamOptions{Reconnect: false}, func(*vraxterv1.TelemetryEvent) error {
		return nil
	}); err != nil {
		t.Fatalf("clean non-reconnect EOF expected nil, got %v", err)
	}
}

func TestUDSRealSocketTransport(t *testing.T) {
	t.Parallel()
	sockPath := filepath.Join(t.TempDir(), "vraxterd.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("AF_UNIX not available in this environment: %v", err)
	}
	srv := grpc.NewServer()
	registerAllServices(srv, &fakeDaemon{})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})

	endpoint := "unix:///" + strings.TrimPrefix(filepath.ToSlash(sockPath), "/")
	cli, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: endpoint,
		Scope:    rpc.Scope{VerticalID: "vraxter-sentinel"},
	})
	if err != nil {
		t.Fatalf("rpc.Dial(UDS): %v", err)
	}
	defer cli.Close()

	h, err := cli.GetHealth(context.Background())
	if err != nil || !h.GetRunning() || h.GetTenantId() != rpc.DefaultTenantID {
		t.Fatalf("UDS GetHealth failed: h=%v err=%v", h, err)
	}
	if cli.Transport() != rpc.TransportUDS {
		t.Fatalf("expected TransportUDS, got %s", cli.Transport())
	}
}

func TestMTLS13RealHandshakeAndPolicyEnforcement(t *testing.T) {
	t.Parallel()
	pki := generateEphemeralPKI(t)

	serverCert, err := tls.X509KeyPair(pki.serverCertPEM, pki.serverKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(pki.caCertPEM)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srvCreds := credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})
	srv := grpc.NewServer(grpc.Creds(srvCreds))
	registerAllServices(srv, &fakeDaemon{})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})

	// 1. In-memory PEM mTLS 1.3 handshake
	cliMem, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "mtls://" + ln.Addr().String(),
		Scope:    rpc.Scope{TenantID: "finserv", VerticalID: "vraxter-sentinel"},
		MTLS: rpc.MTLSConfig{
			ServerName:    "localhost",
			CAPEM:         pki.caCertPEM,
			ClientCertPEM: pki.clientCertPEM,
			ClientKeyPEM:  pki.clientKeyPEM,
		},
	})
	if err != nil {
		t.Fatalf("Dial mTLS PEM: %v", err)
	}
	defer cliMem.Close()
	h, err := cliMem.GetHealth(context.Background())
	if err != nil || !h.GetRunning() || h.GetTenantId() != "finserv" {
		t.Fatalf("mTLS GetHealth failed: h=%v err=%v", h, err)
	}

	// 2. File-based mTLS 1.3 handshake using temp files
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	_ = os.WriteFile(caFile, pki.caCertPEM, 0o600)
	_ = os.WriteFile(certFile, pki.clientCertPEM, 0o600)
	_ = os.WriteFile(keyFile, pki.clientKeyPEM, 0o600)

	cliFile, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "mtls://" + ln.Addr().String(),
		Scope:    rpc.Scope{TenantID: "finserv", VerticalID: "vraxter-sentinel"},
		MTLS: rpc.MTLSConfig{
			ServerName:     "localhost",
			CACertPath:     caFile,
			ClientCertPath: certFile,
			ClientKeyPath:  keyFile,
		},
	})
	if err != nil {
		t.Fatalf("Dial mTLS files: %v", err)
	}
	defer cliFile.Close()
	if _, err := cliFile.GetHealth(context.Background()); err != nil {
		t.Fatalf("mTLS file GetHealth failed: %v", err)
	}

	// 3. Policy rejections: InsecureSkipVerify, TLS 1.2, missing RootCAs, missing cert, plaintext
	clientCert, _ := tls.X509KeyPair(pki.clientCertPEM, pki.clientKeyPEM)
	policyCases := []struct {
		name string
		cfg  rpc.Config
		want error
	}{
		{"empty endpoint", rpc.Config{}, rpc.ErrInvalidConfig},
		{"plaintext http", rpc.Config{Endpoint: "http://127.0.0.1:8080"}, rpc.ErrTransportPolicy},
		{"plaintext tcp", rpc.Config{Endpoint: "tcp://127.0.0.1:8443"}, rpc.ErrTransportPolicy},
		{"empty unix path", rpc.Config{Endpoint: "unix://"}, rpc.ErrInvalidConfig},
		{"bad mtls hostport", rpc.Config{Endpoint: "mtls://no-port"}, rpc.ErrInvalidConfig},
		{"bufconn without dialer", rpc.Config{Endpoint: "bufconn"}, rpc.ErrInvalidConfig},
		{"control char scope", rpc.Config{Endpoint: "unix:///tmp/a.sock", Scope: rpc.Scope{TenantID: "bad\nheader"}}, rpc.ErrInvalidConfig},
		{"InsecureSkipVerify forbidden", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{TLSConfig: &tls.Config{InsecureSkipVerify: true, RootCAs: caPool, Certificates: []tls.Certificate{clientCert}}},
		}, rpc.ErrTransportPolicy},
		{"TLS 1.2 forbidden", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool, Certificates: []tls.Certificate{clientCert}}},
		}, rpc.ErrTransportPolicy},
		{"missing RootCAs", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}}},
		}, rpc.ErrTransportPolicy},
		{"missing client cert", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: caPool}},
		}, rpc.ErrTransportPolicy},
		{"bad CA PEM", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{CAPEM: []byte("bad"), ClientCertPEM: pki.clientCertPEM, ClientKeyPEM: pki.clientKeyPEM},
		}, rpc.ErrInvalidConfig},
		{"bad keypair PEM", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{CAPEM: pki.caCertPEM, ClientCertPEM: []byte("bad"), ClientKeyPEM: []byte("bad")},
		}, rpc.ErrInvalidConfig},
		{"missing CA file", rpc.Config{
			Endpoint: "mtls://127.0.0.1:8443",
			MTLS:     rpc.MTLSConfig{CACertPath: filepath.Join(dir, "nope.crt"), ClientCertPath: certFile, ClientKeyPath: keyFile},
		}, rpc.ErrInvalidConfig},
	}
	for _, tc := range policyCases {
		if _, err := rpc.Dial(context.Background(), tc.cfg); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}

	// Custom valid TLSConfig path
	validCustom, err := rpc.BuildMTLSConfig(rpc.MTLSConfig{
		ServerName: "localhost",
		TLSConfig:  &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{clientCert}},
	})
	if err != nil || validCustom.MinVersion != tls.VersionTLS13 || validCustom.ServerName != "localhost" {
		t.Fatalf("BuildMTLSConfig custom valid failed: cfg=%v err=%v", validCustom, err)
	}
}

func TestErrorMappingAndCanceledContext(t *testing.T) {
	t.Parallel()
	cases := []struct {
		code codes.Code
		want error
	}{
		{codes.Unauthenticated, rpc.ErrUnauthenticated},
		{codes.PermissionDenied, rpc.ErrPermissionDenied},
		{codes.NotFound, rpc.ErrNotFound},
		{codes.InvalidArgument, rpc.ErrInvalidArgument},
		{codes.Aborted, rpc.ErrAborted},
		{codes.FailedPrecondition, rpc.ErrFailedPrecondition},
		{codes.ResourceExhausted, rpc.ErrResourceExhausted},
		{codes.Canceled, rpc.ErrCanceled},
		{codes.DeadlineExceeded, rpc.ErrDeadlineExceeded},
		{codes.Unavailable, rpc.ErrUnavailable},
		{codes.Internal, rpc.ErrInternal},
	}
	for _, tc := range cases {
		d := &fakeDaemon{forcedHealthErr: status.Error(tc.code, "synthetic failure")}
		cli := startBufconnServer(t, d)
		if _, err := cli.GetHealth(context.Background()); !errors.Is(err, tc.want) {
			t.Errorf("code %v -> got %v, want %v", tc.code, err, tc.want)
		}
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rpc.Dial(canceled, rpc.Config{Endpoint: "unix:///tmp/a.sock"}); !errors.Is(err, rpc.ErrCanceled) {
		t.Fatalf("canceled Dial expected ErrCanceled, got %v", err)
	}
}

type ephemeralPKI struct {
	caCertPEM     []byte
	serverCertPEM []byte
	serverKeyPEM  []byte
	clientCertPEM []byte
	clientKeyPEM  []byte
}

func generateEphemeralPKI(t *testing.T) ephemeralPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vraxter-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	issue := func(serial int64, cn string, extUsage x509.ExtKeyUsage) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen leaf key: %v", err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	sCert, sKey := issue(2, "vraxterd", x509.ExtKeyUsageServerAuth)
	cCert, cKey := issue(3, "operator-1", x509.ExtKeyUsageClientAuth)
	return ephemeralPKI{
		caCertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		serverCertPEM: sCert,
		serverKeyPEM:  sKey,
		clientCertPEM: cCert,
		clientKeyPEM:  cKey,
	}
}
