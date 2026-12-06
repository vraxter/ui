package web

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func (b *BFF) handleListObjectives(w http.ResponseWriter, r *http.Request, _ *webSession) {
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 200 {
		limit = l
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.ListObjectives(ctx, &vraxterv1.ListObjectivesRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		Status: strings.TrimSpace(r.URL.Query().Get("status")), Limit: int32(limit),
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleGetObjective(w http.ResponseWriter, r *http.Request, _ *webSession) {
	id := strings.TrimSpace(r.URL.Query().Get("objective_id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "objective_id query param is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.GetObjective(ctx, &vraxterv1.GetObjectiveRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ObjectiveId: id,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetResultJson())
}

func (b *BFF) handleCreateObjective(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var raw json.RawMessage
	if err := decodeLimitedJSON(r, &raw); err != nil || len(raw) == 0 {
		writeJSONError(w, http.StatusBadRequest, "valid Objective spec JSON is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.CreateObjective(ctx, &vraxterv1.CreateObjectiveRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, SpecJson: raw,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetResultJson())
}

func (b *BFF) handleResumeObjective(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		ObjectiveID string `json:"objective_id"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.ObjectiveID) == "" {
		writeJSONError(w, http.StatusBadRequest, "objective_id is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.ResumeObjective(ctx, &vraxterv1.ResumeObjectiveRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ObjectiveId: strings.TrimSpace(req.ObjectiveID),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetResultJson())
}

func (b *BFF) handleAbortObjective(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		ObjectiveID string `json:"objective_id"`
		Reason      string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.ObjectiveID) == "" {
		writeJSONError(w, http.StatusBadRequest, "objective_id is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.AbortObjective(ctx, &vraxterv1.AbortObjectiveRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		ObjectiveId: strings.TrimSpace(req.ObjectiveID), Reason: strings.TrimSpace(req.Reason),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetResultJson())
}

func (b *BFF) handleListApprovals(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.approvCli.ListPending(ctx, &vraxterv1.ListPendingRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleResolveApproval(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		ApprovalID         string          `json:"approval_id"`
		Nonce              string          `json:"nonce"`
		Decision           string          `json:"decision"`
		Reason             string          `json:"reason"`
		SignedApprovalJSON json.RawMessage `json:"signed_approval,omitempty"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.approvCli.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		ApprovalId: req.ApprovalID, Nonce: req.Nonce, Decision: req.Decision,
		Reason: req.Reason, SignedApprovalJson: req.SignedApprovalJSON,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleListCapabilities(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.ListCapabilities(ctx, &vraxterv1.ListCapabilitiesRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetCapabilitiesJson())
}

func (b *BFF) handleListSkills(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.skillCli.ListSkills(ctx, &vraxterv1.ListSkillsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleInspectSkill(w http.ResponseWriter, r *http.Request, _ *webSession) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "name query param is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.skillCli.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Name: name,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleExecuteSkill(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		SkillName      string          `json:"skill_name"`
		Input          json.RawMessage `json:"input"`
		SecretRefs     []string        `json:"secret_refs,omitempty"`
		IdempotencyKey string          `json:"idempotency_key,omitempty"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.SkillName) == "" {
		writeJSONError(w, http.StatusBadRequest, "skill_name is required")
		return
	}
	payload := req.Input
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.skillCli.ExecuteSkill(ctx, &vraxterv1.ExecuteSkillRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		SkillName: strings.TrimSpace(req.SkillName), InputJson: payload,
		SecretRefs: req.SecretRefs, IdempotencyKey: req.IdempotencyKey,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetResultJson())
}
