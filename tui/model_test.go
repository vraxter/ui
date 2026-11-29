package tui_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/tui"
)

type stubConfigServer struct {
	vraxterv1.UnimplementedConfigServiceServer
}

func (stubConfigServer) GetHealth(_ context.Context, req *vraxterv1.GetHealthRequest) (*vraxterv1.GetHealthResponse, error) {
	return &vraxterv1.GetHealthResponse{
		Status: &vraxterv1.HealthStatus{
			Running:          true,
			TenantId:         req.GetTenantId(),
			VerticalId:       req.GetVerticalId(),
			AirgapMode:       true,
			AuditValid:       true,
			AuditEntries:     7,
			CognitiveCircuit: "closed",
		},
	}, nil
}

func (stubConfigServer) GetConfig(_ context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	return &vraxterv1.GetConfigResponse{
		TenantId:   req.GetTenantId(),
		VerticalId: req.GetVerticalId(),
		AirgapMode: true,
		ConfigJson: []byte(`{"airgap_mode":true}`),
	}, nil
}

func newTestClient(t *testing.T) *rpc.Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	vraxterv1.RegisterConfigServiceServer(srv, stubConfigServer{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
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

func TestOptionsNormalize(t *testing.T) {
	t.Parallel()
	if _, err := (tui.Options{}).Normalize(); err == nil {
		t.Fatal("expected error when both Client and Endpoint are empty")
	}
	norm, err := (tui.Options{
		Transport: rpc.Config{Endpoint: "unix:///run/vraxter.sock"},
		Scope:     rpc.Scope{TenantID: "acme", VerticalID: "vraxter-sentinel"},
	}).Normalize()
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if norm.RefreshInterval != tui.DefaultRefreshInterval {
		t.Fatalf("expected default refresh interval, got %v", norm.RefreshInterval)
	}
	if norm.Transport.Scope.TenantID != "acme" || norm.Transport.Scope.VerticalID != "vraxter-sentinel" {
		t.Fatalf("scope override not merged: %+v", norm.Transport.Scope)
	}
}

func TestModelSnapshotViewAndQuit(t *testing.T) {
	t.Parallel()
	cli := newTestClient(t)
	opts := tui.Options{Client: cli, RefreshInterval: time.Second}
	m := tui.NewModel(context.Background(), cli, opts)

	// Initial loading view
	v0 := m.View()
	if !v0.AltScreen || !strings.Contains(v0.Content, "VRAXTER") {
		t.Fatalf("unexpected initial view: alt=%v content=%q", v0.AltScreen, v0.Content)
	}

	// Resize
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(tui.Model)

	// Execute manual refresh command ('r') -> runs GetHealth + GetConfig against bufconn
	updated, cmd := m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	m = updated.(tui.Model)
	if cmd == nil {
		t.Fatal("expected refresh command on 'r'")
	}
	msg := cmd()
	updated, _ = m.Update(msg)
	m = updated.(tui.Model)

	v1 := m.View()
	for _, want := range []string{"RUNNING", "AIRGAP", "VERIFIED (7 entries)", "closed", "20 bytes"} {
		if !strings.Contains(v1.Content, want) {
			t.Errorf("expected view to contain %q, got:\n%s", want, v1.Content)
		}
	}

	// Clean quit on 'q'
	_, quitCmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if quitCmd == nil {
		t.Fatal("expected tea.Quit command on 'q'")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on 'q'")
	}
}
