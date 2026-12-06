package web

import (
	"encoding/json"
	"net/http"
	"strconv"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func (b *BFF) handleListRevocations(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ListRevocations(ctx, &vraxterv1.ListRevocationsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Kind: r.URL.Query().Get("kind"),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetRevocationsJson())
}

func (b *BFF) handleRevoke(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		Reason  string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.Revoke(ctx, &vraxterv1.RevokeRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		Kind: req.Kind, Subject: req.Subject, Reason: req.Reason,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	switch req.Kind {
	case "principal":
		b.RevokePrincipal(req.Subject)
	case "session":
		b.RevokeSession(req.Subject)
	}
	writeRawJSON(w, http.StatusOK, resp.GetRevocationJson())
}

func (b *BFF) handleConfigHistory(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigHistory(ctx, &vraxterv1.ConfigHistoryRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Limit: 25,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionsJson())
}

func (b *BFF) handleConfigDiff(w http.ResponseWriter, r *http.Request, _ *webSession) {
	fromV, _ := strconv.Atoi(r.URL.Query().Get("from"))
	toV, _ := strconv.Atoi(r.URL.Query().Get("to"))
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigDiff(ctx, &vraxterv1.ConfigDiffRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		FromVersion: int32(fromV), ToVersion: int32(toV),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetDiffsJson())
}

func (b *BFF) handleConfigRollback(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		TargetVersion int    `json:"target_version"`
		Reason        string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigRollback(ctx, &vraxterv1.ConfigRollbackRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		TargetVersion: int32(req.TargetVersion), Reason: req.Reason,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionJson())
}

func (b *BFF) handleApplySignedProposal(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Proposal json.RawMessage `json:"proposal"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || len(req.Proposal) == 0 {
		writeJSONError(w, http.StatusBadRequest, "proposal JSON is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ApplySignedProposal(ctx, &vraxterv1.ApplySignedProposalRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ProposalJson: req.Proposal,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionJson())
}
