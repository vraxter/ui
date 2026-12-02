package rpc

import (
	"context"
	"fmt"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// SavePlaybook persists a verified FTS5-indexed episodic runbook in the active scope.
func (c *Client) SavePlaybook(ctx context.Context, sourceSessionID, title, resolution string, tags []string) (*vraxterv1.Playbook, error) {
	t := strings.TrimSpace(title)
	r := strings.TrimSpace(resolution)
	if t == "" || r == "" {
		return nil, fmt.Errorf("PlaybookService.SavePlaybook: %w: title and resolution are required", ErrInvalidArgument)
	}
	resp, err := c.Playbooks.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{
		TenantId:        c.scope.TenantID,
		VerticalId:      c.scope.VerticalID,
		SourceSessionId: strings.TrimSpace(sourceSessionID),
		Title:           t,
		Tags:            tags,
		Resolution:      r,
	})
	if err != nil {
		return nil, sanitizeRPCError("PlaybookService.SavePlaybook", err)
	}
	return resp.GetPlaybook(), nil
}

// PromoteSession promotes a closed collaborative session into a verified Playbook.
func (c *Client) PromoteSession(ctx context.Context, sessionID, title, resolutionOverride string, tags []string) (*vraxterv1.Playbook, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil, fmt.Errorf("PlaybookService.PromoteSession: %w: sessionID is required", ErrInvalidArgument)
	}
	resp, err := c.Playbooks.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{
		TenantId:           c.scope.TenantID,
		VerticalId:         c.scope.VerticalID,
		SessionId:          sid,
		Title:              strings.TrimSpace(title),
		Tags:               tags,
		ResolutionOverride: strings.TrimSpace(resolutionOverride),
	})
	if err != nil {
		return nil, sanitizeRPCError("PlaybookService.PromoteSession", err)
	}
	return resp.GetPlaybook(), nil
}

// SearchPlaybooks executes offline SQLite FTS5 lexical recall via PlaybookService.
func (c *Client) SearchPlaybooks(ctx context.Context, query string, limit int) ([]*vraxterv1.Playbook, error) {
	if limit <= 0 {
		limit = 10
	}
	resp, err := c.Playbooks.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Query:      strings.TrimSpace(query),
		Limit:      int32(limit),
	})
	if err != nil {
		return nil, sanitizeRPCError("PlaybookService.SearchPlaybooks", err)
	}
	return resp.GetPlaybooks(), nil
}
