package web

import (
	"io"
	"net/http"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func (b *BFF) handleListSessions(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.sessionCli.ListSessions(ctx, &vraxterv1.ListSessionsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleGetSession(w http.ResponseWriter, r *http.Request, _ *webSession) {
	id := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "session_id query param is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.sessionCli.GetSession(ctx, &vraxterv1.GetSessionRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, SessionId: id, LastTurns: 100,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleCreateSession(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Title string `json:"title"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Operations Console Session"
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.sessionCli.CreateSession(ctx, &vraxterv1.CreateSessionRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Title: title, MaxTurns: 100, TtlNs: int64(86400_000_000_000),
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleConverse(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		SessionID string `json:"session_id"`
		Message   string `json:"message"`
		PlanMode  string `json:"plan_mode"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.Message) == "" {
		writeJSONError(w, http.StatusBadRequest, "message is required")
		return
	}
	mode := strings.TrimSpace(req.PlanMode)
	if mode == "" {
		mode = "auto"
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.sessionCli.Converse(ctx, &vraxterv1.ConverseRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		SessionId: strings.TrimSpace(req.SessionID), Message: strings.TrimSpace(req.Message), PlanMode: mode,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleResolvePlan(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		SessionID string `json:"session_id"`
		PlanID    string `json:"plan_id"`
		Approved  bool   `json:"approved"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.PlanID) == "" {
		writeJSONError(w, http.StatusBadRequest, "plan_id is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	stream, err := b.sessionCli.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		SessionId: strings.TrimSpace(req.SessionID), PlanId: strings.TrimSpace(req.PlanID), Approved: req.Approved,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	var finalResp *vraxterv1.ConverseResponse
	for {
		ev, sErr := stream.Recv()
		if sErr == io.EOF {
			break
		}
		if sErr != nil {
			writeJSONError(w, http.StatusBadGateway, sErr.Error())
			return
		}
		if ev.GetFinalResponse() != nil {
			finalResp = ev.GetFinalResponse()
		}
	}
	if finalResp == nil {
		writeJSON(w, http.StatusOK, map[string]any{"resolved": true, "approved": req.Approved})
		return
	}
	writeProtoOrErr(w, finalResp, nil)
}

func (b *BFF) handleSearchPlaybooks(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.playbookCli.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Query: r.URL.Query().Get("q"), Limit: 25,
	})
	writeProtoOrErr(w, resp, err)
}
