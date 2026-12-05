package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// ObjectiveSummary projects ObjectiveService JSON responses cleanly for the TUI.
type ObjectiveSummary struct {
	ObjectiveID   string `json:"objective_id"`
	Title         string `json:"title"`
	Status        string `json:"status"`
	ActivePlanVer int    `json:"active_plan_version"`
	FailureReason string `json:"failure_reason,omitempty"`
}

// CapabilitySummary projects CapabilityRegistry JSON responses for the TUI.
type CapabilitySummary struct {
	CapabilityID    string `json:"capability_id"`
	ProviderName    string `json:"provider_name"`
	ProviderVersion string `json:"provider_version"`
	TrustTier       string `json:"trust_tier"`
	ReadOnly        bool   `json:"read_only"`
	RiskClass       string `json:"risk_class"`
}

// ConfigVersionSummary projects immutable canonical ConfigVersionRecord entries.
type ConfigVersionSummary struct {
	Version          int    `json:"version"`
	PrevVersion      int    `json:"prev_version"`
	ConfigHash       string `json:"config_hash"`
	PolicyHash       string `json:"policy_hash"`
	Author           string `json:"author"`
	Reason           string `json:"reason"`
	ValidationStatus string `json:"validation_status"`
	CreatedAt        string `json:"created_at"`
}

// ConfigDiffSummary projects canonical config diff entries.
type ConfigDiffSummary struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Change string `json:"change"`
}

// RevocationSummary projects persistent AdminService revocation records.
type RevocationSummary struct {
	RevocationID string `json:"revocation_id"`
	Kind         string `json:"kind"`
	Subject      string `json:"subject"`
	RevokedBy    string `json:"revoked_by"`
	Reason       string `json:"reason"`
	RevokedAt    string `json:"revoked_at"`
}

// ExecuteSkill invokes SkillService.ExecuteSkill directly (zero LLM, unified route).
func (c *Client) ExecuteSkill(ctx context.Context, skillName string, inputJSON []byte) ([]byte, error) {
	name := strings.TrimSpace(skillName)
	if name == "" {
		return nil, fmt.Errorf("SkillService.ExecuteSkill: %w: skill name required", ErrInvalidArgument)
	}
	resp, err := c.Skills.ExecuteSkill(ctx, &vraxterv1.ExecuteSkillRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		SkillName:  name,
		InputJson:  inputJSON,
	})
	if err != nil {
		return nil, sanitizeRPCError("SkillService.ExecuteSkill", err)
	}
	return resp.GetResultJson(), nil
}

// ListObjectives enumerates persisted Objectives in active scope.
func (c *Client) ListObjectives(ctx context.Context, status string, limit int32) ([]ObjectiveSummary, error) {
	resp, err := c.Objectives.ListObjectives(ctx, &vraxterv1.ListObjectivesRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Status:     strings.TrimSpace(status),
		Limit:      limit,
	})
	if err != nil {
		return nil, sanitizeRPCError("ObjectiveService.ListObjectives", err)
	}
	var out []ObjectiveSummary
	if len(resp.GetObjectivesJson()) > 0 {
		_ = json.Unmarshal(resp.GetObjectivesJson(), &out)
	}
	return out, nil
}

// ResumeObjective resumes a paused_hitl or crash-recovered Objective.
func (c *Client) ResumeObjective(ctx context.Context, objectiveID string) ([]byte, error) {
	id := strings.TrimSpace(objectiveID)
	if id == "" {
		return nil, fmt.Errorf("ObjectiveService.ResumeObjective: %w: objectiveID required", ErrInvalidArgument)
	}
	resp, err := c.Objectives.ResumeObjective(ctx, &vraxterv1.ResumeObjectiveRequest{
		TenantId:    c.scope.TenantID,
		VerticalId:  c.scope.VerticalID,
		ObjectiveId: id,
	})
	if err != nil {
		return nil, sanitizeRPCError("ObjectiveService.ResumeObjective", err)
	}
	return resp.GetResultJson(), nil
}

// AbortObjective aborts a non-terminal Objective and returns its forensic result.
func (c *Client) AbortObjective(ctx context.Context, objectiveID, reason string) ([]byte, error) {
	id := strings.TrimSpace(objectiveID)
	if id == "" {
		return nil, fmt.Errorf("ObjectiveService.AbortObjective: %w: objectiveID required", ErrInvalidArgument)
	}
	resp, err := c.Objectives.AbortObjective(ctx, &vraxterv1.AbortObjectiveRequest{
		TenantId:    c.scope.TenantID,
		VerticalId:  c.scope.VerticalID,
		ObjectiveId: id,
		Reason:      strings.TrimSpace(reason),
	})
	if err != nil {
		return nil, sanitizeRPCError("ObjectiveService.AbortObjective", err)
	}
	return resp.GetResultJson(), nil
}

// ExportEvidence exports the signed forensic EvidenceBundle JSON for objectiveID.
func (c *Client) ExportEvidence(ctx context.Context, objectiveID string) ([]byte, error) {
	id := strings.TrimSpace(objectiveID)
	if id == "" {
		return nil, fmt.Errorf("ObjectiveService.ExportEvidence: %w: objectiveID required", ErrInvalidArgument)
	}
	resp, err := c.Objectives.ExportEvidence(ctx, &vraxterv1.ExportEvidenceRequest{
		TenantId:    c.scope.TenantID,
		VerticalId:  c.scope.VerticalID,
		ObjectiveId: id,
	})
	if err != nil {
		return nil, sanitizeRPCError("ObjectiveService.ExportEvidence", err)
	}
	return resp.GetBundleJson(), nil
}

// ListCapabilities returns discoverable capabilities from CapabilityRegistry.
func (c *Client) ListCapabilities(ctx context.Context) ([]CapabilitySummary, error) {
	resp, err := c.Objectives.ListCapabilities(ctx, &vraxterv1.ListCapabilitiesRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return nil, sanitizeRPCError("ObjectiveService.ListCapabilities", err)
	}
	var out []CapabilitySummary
	if len(resp.GetCapabilitiesJson()) > 0 {
		_ = json.Unmarshal(resp.GetCapabilitiesJson(), &out)
	}
	return out, nil
}

// ListRevocations enumerates persisted revocations via AdminService.
func (c *Client) ListRevocations(ctx context.Context, kind string) ([]RevocationSummary, error) {
	resp, err := c.Admin.ListRevocations(ctx, &vraxterv1.ListRevocationsRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Kind:       strings.TrimSpace(kind),
	})
	if err != nil {
		return nil, sanitizeRPCError("AdminService.ListRevocations", err)
	}
	var out []RevocationSummary
	if len(resp.GetRevocationsJson()) > 0 {
		_ = json.Unmarshal(resp.GetRevocationsJson(), &out)
	}
	return out, nil
}

// Revoke durably revokes a principal, cert_serial, public_key, or session.
func (c *Client) Revoke(ctx context.Context, kind, subject, reason string) (RevocationSummary, error) {
	if strings.TrimSpace(kind) == "" || strings.TrimSpace(subject) == "" {
		return RevocationSummary{}, fmt.Errorf("AdminService.Revoke: %w: kind and subject required", ErrInvalidArgument)
	}
	resp, err := c.Admin.Revoke(ctx, &vraxterv1.RevokeRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Kind:       strings.TrimSpace(kind),
		Subject:    strings.TrimSpace(subject),
		Reason:     strings.TrimSpace(reason),
	})
	if err != nil {
		return RevocationSummary{}, sanitizeRPCError("AdminService.Revoke", err)
	}
	var out RevocationSummary
	_ = json.Unmarshal(resp.GetRevocationJson(), &out)
	return out, nil
}

// ConfigHistory returns immutable canonical configuration versions (newest first).
func (c *Client) ConfigHistory(ctx context.Context, limit int32) ([]ConfigVersionSummary, error) {
	resp, err := c.Admin.ConfigHistory(ctx, &vraxterv1.ConfigHistoryRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Limit:      limit,
	})
	if err != nil {
		return nil, sanitizeRPCError("AdminService.ConfigHistory", err)
	}
	var out []ConfigVersionSummary
	if len(resp.GetVersionsJson()) > 0 {
		_ = json.Unmarshal(resp.GetVersionsJson(), &out)
	}
	return out, nil
}

// ConfigDiff returns canonical path-by-path diffs between two config versions.
func (c *Client) ConfigDiff(ctx context.Context, fromVersion, toVersion int32) ([]ConfigDiffSummary, error) {
	resp, err := c.Admin.ConfigDiff(ctx, &vraxterv1.ConfigDiffRequest{
		TenantId:    c.scope.TenantID,
		VerticalId:  c.scope.VerticalID,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
	})
	if err != nil {
		return nil, sanitizeRPCError("AdminService.ConfigDiff", err)
	}
	var out []ConfigDiffSummary
	if len(resp.GetDiffsJson()) > 0 {
		_ = json.Unmarshal(resp.GetDiffsJson(), &out)
	}
	return out, nil
}

// ConfigRollback restores targetVersion through AdminService.ConfigRollback.
func (c *Client) ConfigRollback(ctx context.Context, targetVersion int32, reason string) (ConfigVersionSummary, error) {
	if targetVersion <= 0 {
		return ConfigVersionSummary{}, fmt.Errorf("AdminService.ConfigRollback: %w: target version must be > 0", ErrInvalidArgument)
	}
	resp, err := c.Admin.ConfigRollback(ctx, &vraxterv1.ConfigRollbackRequest{
		TenantId:      c.scope.TenantID,
		VerticalId:    c.scope.VerticalID,
		TargetVersion: targetVersion,
		Reason:        strings.TrimSpace(reason),
	})
	if err != nil {
		return ConfigVersionSummary{}, sanitizeRPCError("AdminService.ConfigRollback", err)
	}
	var out ConfigVersionSummary
	_ = json.Unmarshal(resp.GetVersionJson(), &out)
	return out, nil
}
