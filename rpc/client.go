package rpc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// Client is the unified, scope-aware Vraxter gRPC client exposing ergonomic
// wrappers over all six vraxter.v1 services.
type Client struct {
	conn      *grpc.ClientConn
	scope     Scope
	transport TransportKind
	endpoint  string

	Config    vraxterv1.ConfigServiceClient
	Events    vraxterv1.EventServiceClient
	Approvals vraxterv1.ApprovalServiceClient
	Skills    vraxterv1.SkillServiceClient
	Audit     vraxterv1.AuditServiceClient
	Sessions  vraxterv1.SessionServiceClient
	Topology   vraxterv1.TopologyServiceClient
	Playbooks  vraxterv1.PlaybookServiceClient
	Objectives vraxterv1.ObjectiveServiceClient
	Admin      vraxterv1.AdminServiceClient
}

// NewFromConn wraps an existing *grpc.ClientConn with typed service clients.
func NewFromConn(conn *grpc.ClientConn, scope Scope, kind TransportKind, endpoint string) *Client {
	return &Client{
		conn:       conn,
		scope:      scope,
		transport:  kind,
		endpoint:   endpoint,
		Config:     vraxterv1.NewConfigServiceClient(conn),
		Events:     vraxterv1.NewEventServiceClient(conn),
		Approvals:  vraxterv1.NewApprovalServiceClient(conn),
		Skills:     vraxterv1.NewSkillServiceClient(conn),
		Audit:      vraxterv1.NewAuditServiceClient(conn),
		Sessions:   vraxterv1.NewSessionServiceClient(conn),
		Topology:   vraxterv1.NewTopologyServiceClient(conn),
		Playbooks:  vraxterv1.NewPlaybookServiceClient(conn),
		Objectives: vraxterv1.NewObjectiveServiceClient(conn),
		Admin:      vraxterv1.NewAdminServiceClient(conn),
	}
}

// Scope returns the active tenant/vertical scope bound to this client.
func (c *Client) Scope() Scope { return c.scope }

// Transport returns the active wire transport mode (uds, mtls, or bufconn).
func (c *Client) Transport() TransportKind { return c.transport }

// Endpoint returns the configured endpoint URI string.
func (c *Client) Endpoint() string { return c.endpoint }

// Close closes the underlying gRPC ClientConn cleanly.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// GetHealth queries ConfigService.GetHealth for the configured scope.
func (c *Client) GetHealth(ctx context.Context) (*vraxterv1.HealthStatus, error) {
	resp, err := c.Config.GetHealth(ctx, &vraxterv1.GetHealthRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("ConfigService.GetHealth", err)
	}
	return resp.GetStatus(), nil
}

// GetConfig fetches the sanitized, secret-free live VerticalConfig JSON.
func (c *Client) GetConfig(ctx context.Context) (*vraxterv1.GetConfigResponse, error) {
	resp, err := c.Config.GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("ConfigService.GetConfig", err)
	}
	return resp, nil
}

// UpdateConfig submits a hot-reload VerticalConfig update (requires security_admin).
func (c *Client) UpdateConfig(ctx context.Context, configJSON []byte) (*vraxterv1.UpdateConfigResponse, error) {
	if len(configJSON) == 0 {
		return nil, fmt.Errorf("ConfigService.UpdateConfig: %w: empty config payload", ErrInvalidArgument)
	}
	resp, err := c.Config.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		ConfigJson: configJSON,
	})
	if err != nil {
		return nil, sanitizeRPCError("ConfigService.UpdateConfig", err)
	}
	return resp, nil
}

// IngestEvent emits an Event to EventService.IngestEvent (filling default scope if empty).
func (c *Client) IngestEvent(ctx context.Context, ev *vraxterv1.Event, syncMode bool) (*vraxterv1.IngestEventResponse, error) {
	if ev == nil {
		return nil, fmt.Errorf("EventService.IngestEvent: %w: event is required", ErrInvalidArgument)
	}
	scoped := &vraxterv1.Event{
		Id:              ev.GetId(),
		TenantId:        defaultIfEmpty(ev.GetTenantId(), c.scope.TenantID),
		VerticalId:      defaultIfEmpty(ev.GetVerticalId(), c.scope.VerticalID),
		Source:          defaultIfEmpty(ev.GetSource(), "vraxter-ui"),
		Kind:            ev.GetKind(),
		TimestampUnixNs: ev.GetTimestampUnixNs(),
		PayloadJson:     ev.GetPayloadJson(),
		Metadata:        ev.GetMetadata(),
		SessionId:       ev.GetSessionId(),
	}
	if scoped.TimestampUnixNs == 0 {
		scoped.TimestampUnixNs = time.Now().UTC().UnixNano()
	}
	resp, err := c.Events.IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Event: scoped,
		Sync:  syncMode,
	})
	if err != nil {
		return nil, sanitizeRPCError("EventService.IngestEvent", err)
	}
	return resp, nil
}

// ListPendingApprovals returns all scoped pending HITL approval tickets.
func (c *Client) ListPendingApprovals(ctx context.Context) ([]*vraxterv1.ApprovalTicket, error) {
	resp, err := c.Approvals.ListPending(ctx, &vraxterv1.ListPendingRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("ApprovalService.ListPending", err)
	}
	return resp.GetTickets(), nil
}

// GetApproval fetches a single scoped HITL approval ticket by ID.
func (c *Client) GetApproval(ctx context.Context, approvalID string) (*vraxterv1.ApprovalTicket, error) {
	id := strings.TrimSpace(approvalID)
	if id == "" {
		return nil, fmt.Errorf("ApprovalService.GetApproval: %w: approvalID is required", ErrInvalidArgument)
	}
	resp, err := c.Approvals.GetApproval(ctx, &vraxterv1.GetApprovalRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		ApprovalId: id,
	})
	if err != nil {
		return nil, sanitizeRPCError("ApprovalService.GetApproval", err)
	}
	return resp.GetTicket(), nil
}

// ResolveApproval approves or rejects a pending HITL approval ticket using its single-use nonce.
func (c *Client) ResolveApproval(ctx context.Context, approvalID, nonce, decision, reason string) (*vraxterv1.ResolveApprovalResponse, error) {
	id := strings.TrimSpace(approvalID)
	dec := strings.ToLower(strings.TrimSpace(decision))
	if id == "" || strings.TrimSpace(nonce) == "" {
		return nil, fmt.Errorf("ApprovalService.ResolveApproval: %w: approvalID and nonce are required", ErrInvalidArgument)
	}
	if dec != "approve" && dec != "reject" {
		return nil, fmt.Errorf("ApprovalService.ResolveApproval: %w: decision must be approve or reject", ErrInvalidArgument)
	}
	resp, err := c.Approvals.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		ApprovalId: id,
		Nonce:      strings.TrimSpace(nonce),
		Decision:   dec,
		Reason:     strings.TrimSpace(reason),
	})
	if err != nil {
		return nil, sanitizeRPCError("ApprovalService.ResolveApproval", err)
	}
	return resp, nil
}

// ListSkills enumerates all loaded WASM skills in the active scope.
func (c *Client) ListSkills(ctx context.Context) ([]*vraxterv1.SkillInfo, error) {
	resp, err := c.Skills.ListSkills(ctx, &vraxterv1.ListSkillsRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("SkillService.ListSkills", err)
	}
	return resp.GetSkills(), nil
}

// InspectSkill retrieves read-only metadata for a loaded WASM skill.
func (c *Client) InspectSkill(ctx context.Context, name string) (*vraxterv1.SkillInfo, error) {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return nil, fmt.Errorf("SkillService.InspectSkill: %w: skill name is required", ErrInvalidArgument)
	}
	resp, err := c.Skills.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Name:       clean,
	})
	if err != nil {
		return nil, sanitizeRPCError("SkillService.InspectSkill", err)
	}
	return resp.GetSkill(), nil
}

// VerifySkill performs stateless cryptographic and sandbox validation of a skill bundle.
func (c *Client) VerifySkill(ctx context.Context, manifestJSON, wasmBytes []byte) (*vraxterv1.VerifySkillResponse, error) {
	resp, err := c.Skills.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{
		TenantId:     c.scope.TenantID,
		VerticalId:   c.scope.VerticalID,
		ManifestJson: manifestJSON,
		WasmBytes:    wasmBytes,
	})
	if err != nil {
		return nil, sanitizeRPCError("SkillService.VerifySkill", err)
	}
	return resp, nil
}

// LoadBundle registers a verified skill bundle into the live daemon (requires security_admin).
func (c *Client) LoadBundle(ctx context.Context, manifestJSON, wasmBytes []byte) (*vraxterv1.SkillInfo, error) {
	resp, err := c.Skills.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{
		TenantId:     c.scope.TenantID,
		VerticalId:   c.scope.VerticalID,
		ManifestJson: manifestJSON,
		WasmBytes:    wasmBytes,
	})
	if err != nil {
		return nil, sanitizeRPCError("SkillService.LoadBundle", err)
	}
	return resp.GetSkill(), nil
}

// QueryAudit fetches paginated forensic ledger entries for the active scope.
func (c *Client) QueryAudit(ctx context.Context, kind string, afterSeq uint64, limit int32) ([]*vraxterv1.AuditEntry, error) {
	resp, err := c.Audit.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Kind:       strings.TrimSpace(kind),
		AfterSeq:   afterSeq,
		Limit:      limit,
	})
	if err != nil {
		return nil, sanitizeRPCError("AuditService.QueryAudit", err)
	}
	return resp.GetEntries(), nil
}

// VerifyChain executes full dual-sink cryptographic hash-chain & Ed25519 verification.
func (c *Client) VerifyChain(ctx context.Context) (*vraxterv1.VerifyChainResponse, error) {
	resp, err := c.Audit.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("AuditService.VerifyChain", err)
	}
	return resp, nil
}

// CreateSession creates a new collaborative operator session in the active scope.
func (c *Client) CreateSession(ctx context.Context, title, correlationID string, maxTurns int32, ttl time.Duration) (*vraxterv1.Session, error) {
	resp, err := c.Sessions.CreateSession(ctx, &vraxterv1.CreateSessionRequest{
		TenantId:      c.scope.TenantID,
		VerticalId:    c.scope.VerticalID,
		Title:         strings.TrimSpace(title),
		CorrelationId: strings.TrimSpace(correlationID),
		MaxTurns:      maxTurns,
		TtlNs:         ttl.Nanoseconds(),
	})
	if err != nil {
		return nil, sanitizeRPCError("SessionService.CreateSession", err)
	}
	return resp.GetSession(), nil
}

// ListSessions lists caller-accessible sessions within the active scope.
func (c *Client) ListSessions(ctx context.Context) ([]*vraxterv1.Session, error) {
	resp, err := c.Sessions.ListSessions(ctx, &vraxterv1.ListSessionsRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("SessionService.ListSessions", err)
	}
	return resp.GetSessions(), nil
}

// GetSession retrieves a session and its trailing turns.
func (c *Client) GetSession(ctx context.Context, sessionID string, lastTurns int32) (*vraxterv1.Session, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return nil, fmt.Errorf("SessionService.GetSession: %w: sessionID is required", ErrInvalidArgument)
	}
	resp, err := c.Sessions.GetSession(ctx, &vraxterv1.GetSessionRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		SessionId:  id,
		LastTurns:  lastTurns,
	})
	if err != nil {
		return nil, sanitizeRPCError("SessionService.GetSession", err)
	}
	return resp.GetSession(), nil
}

// CloseSession closes an active session owned by the caller.
func (c *Client) CloseSession(ctx context.Context, sessionID string) (*vraxterv1.Session, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return nil, fmt.Errorf("SessionService.CloseSession: %w: sessionID is required", ErrInvalidArgument)
	}
	resp, err := c.Sessions.CloseSession(ctx, &vraxterv1.CloseSessionRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		SessionId:  id,
	})
	if err != nil {
		return nil, sanitizeRPCError("SessionService.CloseSession", err)
	}
	return resp.GetSession(), nil
}

func defaultIfEmpty(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}
