package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// handlePrepareRBACProposal builds an unsigned canonical ConfigProposal JSON for
// adding, updating, or removing an explicit RBAC principal binding, strictly over
// gRPC ConfigService.GetConfig (zero disk access; must still be signed off-host
// with config_admin.key before applying).
func (b *BFF) handlePrepareRBACProposal(w http.ResponseWriter, r *http.Request, sess *webSession) {
	var req struct {
		Action            string `json:"action"` // "upsert" | "remove"
		PrincipalID       string `json:"principal_id"`
		Role              string `json:"role"`
		ApproverPubKeyHex string `json:"approver_pub_key_hex,omitempty"`
		Reason            string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "upsert"
	}
	pid := strings.TrimSpace(req.PrincipalID)
	if pid == "" || pid == "*" {
		writeJSONError(w, http.StatusBadRequest, "explicit non-wildcard principal_id is required")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if action == "upsert" && !validRoles[role] {
		writeJSONError(w, http.StatusBadRequest, "valid role is required (viewer|operator|identity_admin|policy_admin|crypto_admin|security_admin)")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "RBAC binding update via Operations Console"
	}

	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	cfgResp, err := b.configCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	baseJSON := cfgResp.GetConfigJson()
	var doc map[string]any
	if err := json.Unmarshal(baseJSON, &doc); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "decode active config failed")
		return
	}

	sec, _ := doc["security"].(map[string]any)
	if sec == nil {
		sec = map[string]any{}
		doc["security"] = sec
	}
	rbac, _ := sec["rbac"].(map[string]any)
	if rbac == nil {
		rbac = map[string]any{}
		sec["rbac"] = rbac
	}
	existing, _ := rbac["bindings"].([]any)
	var updated []any
	replaced := false
	for _, item := range existing {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(asStr(m["principal_id"])), pid) {
			if action == "remove" {
				replaced = true
				continue
			}
			m["role"] = role
			if pk := strings.TrimSpace(req.ApproverPubKeyHex); pk != "" {
				m["approver_pub_key_hex"] = pk
			}
			updated = append(updated, m)
			replaced = true
			continue
		}
		updated = append(updated, m)
	}
	tenantID := strings.TrimSpace(b.cfg.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(cfgResp.GetTenantId())
	}
	if tenantID == "" {
		tenantID = strings.TrimSpace(asStr(doc["tenant_id"]))
	}
	verticalID := strings.TrimSpace(b.cfg.VerticalID)
	if verticalID == "" {
		verticalID = strings.TrimSpace(cfgResp.GetVerticalId())
	}
	if verticalID == "" {
		verticalID = strings.TrimSpace(asStr(doc["vertical_id"]))
	}

	if action == "upsert" && !replaced {
		entry := map[string]any{
			"principal_id": pid,
			"tenant_id":    tenantID,
			"vertical_id":  verticalID,
			"role":         role,
		}
		if pk := strings.TrimSpace(req.ApproverPubKeyHex); pk != "" {
			entry["approver_pub_key_hex"] = pk
		}
		updated = append(updated, entry)
	}
	rbac["bindings"] = updated

	nextJSON, err := json.Marshal(doc)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode updated config failed")
		return
	}

	var propJSON []byte
	if b.cfg.PrepareConfigProposal != nil {
		propJSON, err = b.cfg.PrepareConfigProposal(baseJSON, nextJSON, sess.Operator, reason)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		baseSum := sha256.Sum256(baseJSON)
		nextSum := sha256.Sum256(nextJSON)
		propJSON, _ = json.MarshalIndent(map[string]any{
			"proposal_id":          randomHex(16),
			"tenant_id":            b.cfg.TenantID,
			"vertical_id":          b.cfg.VerticalID,
			"base_config_hash":     hex.EncodeToString(baseSum[:]),
			"proposed_config_hash": hex.EncodeToString(nextSum[:]),
			"author":               sess.Operator,
			"reason":               reason,
			"canonical_yaml":       string(nextJSON),
			"created_at":           b.now().UTC().Format(time.RFC3339),
		}, "", "  ")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "prepared_unsigned",
		"filename":     "rbac-proposal.json",
		"sign_command": "vraxter config sign-proposal --in rbac-proposal.json --key config_admin.key --out rbac-proposal-signed.json",
		"proposal":     json.RawMessage(propJSON),
	})
}

func asStr(v any) string {
	s, _ := v.(string)
	return s
}
