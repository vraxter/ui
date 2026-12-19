package web

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	hubclient "github.com/vraxter/hub/client"
)

func (b *BFF) handleHealth(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.configCli.GetHealth(ctx, &vraxterv1.GetHealthRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleGetConfig(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.configCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetConfigJson())
}

func (b *BFF) handleBlastRadius(w http.ResponseWriter, r *http.Request, _ *webSession) {
	root := strings.TrimSpace(r.URL.Query().Get("root"))
	if root == "" {
		writeJSONError(w, http.StatusBadRequest, "root query param is required")
		return
	}
	depth := 3
	if d, err := strconv.Atoi(r.URL.Query().Get("depth")); err == nil && d > 0 && d <= 8 {
		depth = d
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.topoCli.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, RootNodeId: root, MaxDepth: int32(depth),
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleAuditVerify(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.auditCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleAuditQuery(w http.ResponseWriter, r *http.Request, _ *webSession) {
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 200 {
		limit = l
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	var afterSeq uint64
	hasAfterSeq := false
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
			afterSeq = v
			hasAfterSeq = true
		}
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	if !hasAfterSeq && kind == "" {
		if vResp, vErr := b.auditCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
			TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		}); vErr == nil && vResp.GetLastSeq() > uint64(limit) {
			afterSeq = vResp.GetLastSeq() - uint64(limit)
		}
	}
	resp, err := b.auditCli.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		Kind: kind, AfterSeq: afterSeq, Limit: int32(limit),
	})
	writeProtoOrErr(w, resp, err)
}

func (b *BFF) handleExportEvidence(w http.ResponseWriter, r *http.Request, _ *webSession) {
	objID := strings.TrimSpace(r.URL.Query().Get("objective_id"))
	if objID == "" {
		writeJSONError(w, http.StatusBadRequest, "objective_id query param is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.objCli.ExportEvidence(ctx, &vraxterv1.ExportEvidenceRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ObjectiveId: objID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetBundleJson())
}

func (b *BFF) handleVerifyEvidence(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		ObjectiveID   string `json:"objective_id"`
		TrustedPubKey string `json:"trusted_pub_key,omitempty"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.ObjectiveID) == "" {
		writeJSONError(w, http.StatusBadRequest, "objective_id is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	expResp, err := b.objCli.ExportEvidence(ctx, &vraxterv1.ExportEvidenceRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ObjectiveId: strings.TrimSpace(req.ObjectiveID),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	rawBundle := expResp.GetBundleJson()
	var hdr struct {
		BundleID       string `json:"bundle_id"`
		ObjectiveID    string `json:"objective_id"`
		AssuranceLevel string `json:"assurance_level"`
		AssuranceNote  string `json:"assurance_note"`
		AuditSeqFrom   uint64 `json:"audit_seq_from"`
		AuditSeqTo     uint64 `json:"audit_seq_to"`
		AuditHeadHash  string `json:"audit_head_hash"`
		SignerPubKey   string `json:"signer_pub_key"`
		Signature      string `json:"signature"`
	}
	if err := json.Unmarshal(rawBundle, &hdr); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "invalid evidence bundle JSON")
		return
	}
	pubHex := strings.TrimSpace(req.TrustedPubKey)
	if pubHex == "" {
		pubHex = strings.TrimSpace(b.cfg.TrustedAuditPubKeyHex)
	}
	if pubHex == "" {
		writeJSONError(w, http.StatusBadRequest, "trusted_pub_key is required; self-asserted signer_pub_key is never trusted")
		return
	}
	pubBytes, hexErr := hex.DecodeString(pubHex)
	var verifyErr error
	if hexErr != nil || len(pubBytes) != ed25519.PublicKeySize {
		verifyErr = errors.New("invalid Ed25519 public key")
	} else if b.cfg.VerifyEvidence != nil {
		verifyErr = b.cfg.VerifyEvidence(rawBundle, pubBytes)
	} else {
		verifyErr = verifyEvidenceStandalone(rawBundle, ed25519.PublicKey(pubBytes), hdr.Signature)
	}
	chainResp, chainErr := b.auditCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	chainValid := chainErr == nil && chainResp.GetValid() && chainResp.GetDualSinkConsistent()
	verdict := map[string]any{
		"bundle_id":       hdr.BundleID,
		"objective_id":    hdr.ObjectiveID,
		"signature_valid": verifyErr == nil,
		"chain_valid":     chainValid,
		"assurance_level": hdr.AssuranceLevel,
		"assurance_note":  hdr.AssuranceNote,
		"signer_pub_key":  hdr.SignerPubKey,
		"audit_seq_range": []uint64{hdr.AuditSeqFrom, hdr.AuditSeqTo},
		"audit_head_hash": hdr.AuditHeadHash,
		"verified_at":     b.now().UTC().Format(time.RFC3339),
	}
	if verifyErr != nil {
		verdict["error"] = verifyErr.Error()
	}
	writeJSON(w, http.StatusOK, verdict)
}

func verifyEvidenceStandalone(rawBundle []byte, pub ed25519.PublicKey, sigHex string) error {
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed Ed25519 signature")
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBundle, &doc); err != nil {
		return err
	}
	doc["signature"] = ""
	unsignedRaw, _ := json.Marshal(doc)
	canon, err := hubclient.CanonicalizeJSON(unsignedRaw)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canon, sig) {
		return errors.New("Ed25519 signature did not verify")
	}
	return nil
}
