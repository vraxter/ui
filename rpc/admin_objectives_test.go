package rpc_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
)

type fakeP2Daemon struct {
	vraxterv1.UnimplementedSkillServiceServer
	vraxterv1.UnimplementedObjectiveServiceServer
	vraxterv1.UnimplementedAdminServiceServer

	forceErr error
}

func (f *fakeP2Daemon) ExecuteSkill(_ context.Context, req *vraxterv1.ExecuteSkillRequest) (*vraxterv1.ExecuteSkillResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ExecuteSkillResponse{
		ResultJson: []byte(`{"skill":"` + req.GetSkillName() + `","status":"ok"}`),
	}, nil
}

func (f *fakeP2Daemon) ListObjectives(_ context.Context, _ *vraxterv1.ListObjectivesRequest) (*vraxterv1.ListObjectivesResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ListObjectivesResponse{
		ObjectivesJson: []byte(`[{"objective_id":"obj-1","title":"Check TLS","status":"completed","active_plan_version":1}]`),
	}, nil
}

func (f *fakeP2Daemon) ResumeObjective(_ context.Context, req *vraxterv1.ResumeObjectiveRequest) (*vraxterv1.ResumeObjectiveResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ResumeObjectiveResponse{
		ResultJson: []byte(`{"objective_id":"` + req.GetObjectiveId() + `","status":"running"}`),
	}, nil
}

func (f *fakeP2Daemon) AbortObjective(_ context.Context, req *vraxterv1.AbortObjectiveRequest) (*vraxterv1.AbortObjectiveResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.AbortObjectiveResponse{
		ResultJson: []byte(`{"objective_id":"` + req.GetObjectiveId() + `","status":"aborted","reason":"` + req.GetReason() + `"}`),
	}, nil
}

func (f *fakeP2Daemon) ExportEvidence(_ context.Context, req *vraxterv1.ExportEvidenceRequest) (*vraxterv1.ExportEvidenceResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ExportEvidenceResponse{
		BundleJson: []byte(`{"schema_version":"vraxter.evidence.v1","objective_id":"` + req.GetObjectiveId() + `","verification_mode":"offline_bundle"}`),
	}, nil
}

func (f *fakeP2Daemon) ListCapabilities(_ context.Context, _ *vraxterv1.ListCapabilitiesRequest) (*vraxterv1.ListCapabilitiesResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ListCapabilitiesResponse{
		CapabilitiesJson: []byte(`[{"capability_id":"tls.audit","provider_name":"tls-cert-audit","provider_version":"1.0.0","trust_tier":"corporate","read_only":true,"risk_class":"low"}]`),
	}, nil
}

func (f *fakeP2Daemon) ListRevocations(_ context.Context, _ *vraxterv1.ListRevocationsRequest) (*vraxterv1.ListRevocationsResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ListRevocationsResponse{
		RevocationsJson: []byte(`[{"revocation_id":"rev-1","kind":"principal","subject":"ex-op","revoked_by":"identity-admin","reason":"offboarded"}]`),
	}, nil
}

func (f *fakeP2Daemon) Revoke(_ context.Context, req *vraxterv1.RevokeRequest) (*vraxterv1.RevokeResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.RevokeResponse{
		RevocationJson: []byte(`{"revocation_id":"rev-2","kind":"` + req.GetKind() + `","subject":"` + req.GetSubject() + `","reason":"` + req.GetReason() + `"}`),
	}, nil
}

func (f *fakeP2Daemon) ConfigHistory(_ context.Context, _ *vraxterv1.ConfigHistoryRequest) (*vraxterv1.ConfigHistoryResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ConfigHistoryResponse{
		VersionsJson: []byte(`[{"version":2,"prev_version":1,"config_hash":"abcd1234","author":"policy-admin","reason":"tighten","validation_status":"valid"}]`),
	}, nil
}

func (f *fakeP2Daemon) ConfigDiff(_ context.Context, _ *vraxterv1.ConfigDiffRequest) (*vraxterv1.ConfigDiffResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ConfigDiffResponse{
		DiffsJson: []byte(`[{"path":"security.airgap_mode","before":"false","after":"true","change":"modified"}]`),
	}, nil
}

func (f *fakeP2Daemon) ConfigRollback(_ context.Context, req *vraxterv1.ConfigRollbackRequest) (*vraxterv1.ConfigRollbackResponse, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	return &vraxterv1.ConfigRollbackResponse{
		VersionJson: []byte(`{"version":3,"prev_version":2,"config_hash":"beef9999","author":"policy-admin","reason":"` + req.GetReason() + `","validation_status":"valid"}`),
	}, nil
}

func startP2Bufconn(t *testing.T, d *fakeP2Daemon) *rpc.Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	vraxterv1.RegisterSkillServiceServer(srv, d)
	vraxterv1.RegisterObjectiveServiceServer(srv, d)
	vraxterv1.RegisterAdminServiceServer(srv, d)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	cli, err := rpc.Dial(context.Background(), rpc.Config{
		Endpoint: "bufconn",
		Scope:    rpc.Scope{TenantID: "acme", VerticalID: "secops"},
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

func TestAdminAndObjectiveClientRPCs(t *testing.T) {
	t.Parallel()
	d := &fakeP2Daemon{}
	cli := startP2Bufconn(t, d)
	ctx := context.Background()

	// Happy paths
	if out, err := cli.ExecuteSkill(ctx, "sensor-guard-rs", []byte(`{"temp":24}`)); err != nil || len(out) == 0 {
		t.Fatalf("ExecuteSkill failed: out=%s err=%v", out, err)
	}
	if objs, err := cli.ListObjectives(ctx, "", 10); err != nil || len(objs) != 1 || objs[0].ObjectiveID != "obj-1" {
		t.Fatalf("ListObjectives failed: %+v err=%v", objs, err)
	}
	if out, err := cli.ResumeObjective(ctx, "obj-1"); err != nil || len(out) == 0 {
		t.Fatalf("ResumeObjective failed: %s err=%v", out, err)
	}
	if out, err := cli.AbortObjective(ctx, "obj-1", "maintenance"); err != nil || len(out) == 0 {
		t.Fatalf("AbortObjective failed: %s err=%v", out, err)
	}
	if out, err := cli.ExportEvidence(ctx, "obj-1"); err != nil || len(out) == 0 {
		t.Fatalf("ExportEvidence failed: %s err=%v", out, err)
	}
	if caps, err := cli.ListCapabilities(ctx); err != nil || len(caps) != 1 || !caps[0].ReadOnly {
		t.Fatalf("ListCapabilities failed: %+v err=%v", caps, err)
	}
	if revs, err := cli.ListRevocations(ctx, "principal"); err != nil || len(revs) != 1 || revs[0].Subject != "ex-op" {
		t.Fatalf("ListRevocations failed: %+v err=%v", revs, err)
	}
	if rec, err := cli.Revoke(ctx, "principal", "demo-op", "audit test"); err != nil || rec.Subject != "demo-op" {
		t.Fatalf("Revoke failed: %+v err=%v", rec, err)
	}
	if vers, err := cli.ConfigHistory(ctx, 5); err != nil || len(vers) != 1 || vers[0].Version != 2 {
		t.Fatalf("ConfigHistory failed: %+v err=%v", vers, err)
	}
	if diffs, err := cli.ConfigDiff(ctx, 1, 2); err != nil || len(diffs) != 1 || diffs[0].Path != "security.airgap_mode" {
		t.Fatalf("ConfigDiff failed: %+v err=%v", diffs, err)
	}
	if rb, err := cli.ConfigRollback(ctx, 1, "revert"); err != nil || rb.Version != 3 {
		t.Fatalf("ConfigRollback failed: %+v err=%v", rb, err)
	}

	// Validation errors
	if _, err := cli.ExecuteSkill(ctx, "  ", nil); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty skill, got %v", err)
	}
	if _, err := cli.ResumeObjective(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty ResumeObjective, got %v", err)
	}
	if _, err := cli.AbortObjective(ctx, "", "x"); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty AbortObjective, got %v", err)
	}
	if _, err := cli.ExportEvidence(ctx, ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty ExportEvidence, got %v", err)
	}
	if _, err := cli.Revoke(ctx, "", "sub", ""); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty Revoke, got %v", err)
	}
	if _, err := cli.ConfigRollback(ctx, 0, "bad"); !errors.Is(err, rpc.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for ConfigRollback version 0, got %v", err)
	}

	// Sanitized gRPC error paths
	d.forceErr = status.Error(codes.PermissionDenied, "rbac denied")
	if _, err := cli.ExecuteSkill(ctx, "x", nil); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ListObjectives(ctx, "", 10); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ResumeObjective(ctx, "obj-1"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.AbortObjective(ctx, "obj-1", "r"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ExportEvidence(ctx, "obj-1"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ListCapabilities(ctx); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ListRevocations(ctx, ""); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.Revoke(ctx, "principal", "u", "r"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ConfigHistory(ctx, 5); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ConfigDiff(ctx, 1, 2); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
	if _, err := cli.ConfigRollback(ctx, 1, "r"); !errors.Is(err, rpc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
}
