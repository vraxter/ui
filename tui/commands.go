package tui

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
)

func fetchSnapshotCmd(parent context.Context, client *rpc.Client) tea.Cmd {
	return func() tea.Msg {
		now := time.Now().UTC()
		if client == nil {
			return snapshotMsg{err: rpc.ErrUnavailable, fetchedAt: now}
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()

		health, err := client.GetHealth(ctx)
		if err != nil {
			return snapshotMsg{err: err, fetchedAt: now}
		}
		cfg, _ := client.GetConfig(ctx)
		approvals, _ := client.ListPendingApprovals(ctx)
		sessions, _ := client.ListSessions(ctx)
		auditResp, _ := client.VerifyChain(ctx)
		objectives, _ := client.ListObjectives(ctx, "", 25)
		capabilities, _ := client.ListCapabilities(ctx)
		cfgVers, _ := client.ConfigHistory(ctx, 5)
		revocations, _ := client.ListRevocations(ctx, "")

		return snapshotMsg{
			health:         health,
			config:         cfg,
			approvals:      approvals,
			sessions:       sessions,
			auditVerify:    auditResp,
			objectives:     objectives,
			capabilities:   capabilities,
			configVersions: cfgVers,
			revocations:    revocations,
			fetchedAt:      now,
		}
	}
}

func startTelemetryCmd(parent context.Context, client *rpc.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return telemetryEndedMsg{err: rpc.ErrUnavailable}
		}
		ch := make(chan telemetryStreamPacket, 32)
		go func() {
			defer close(ch)
			err := client.SubscribeTelemetry(parent, rpc.TelemetryStreamOptions{
				Reconnect:      true,
				InitialBackoff: 500 * time.Millisecond,
				MaxBackoff:     5 * time.Second,
			}, func(ev *vraxterv1.TelemetryEvent) error {
				select {
				case ch <- telemetryStreamPacket{event: ev}:
					return nil
				case <-parent.Done():
					return parent.Err()
				}
			})
			if err != nil && parent.Err() == nil {
				select {
				case ch <- telemetryStreamPacket{err: err}:
				default:
				}
			}
		}()
		return telemetryStreamReadyMsg{ch: ch}
	}
}

func waitTelemetryCmd(ch <-chan telemetryStreamPacket) tea.Cmd {
	return func() tea.Msg {
		pkt, ok := <-ch
		if !ok {
			return telemetryEndedMsg{}
		}
		if pkt.err != nil {
			return telemetryEndedMsg{err: pkt.err}
		}
		return telemetryEventMsg{event: pkt.event, ch: ch}
	}
}

func startConverseStreamCmd(parent context.Context, client *rpc.Client, req *vraxterv1.ConverseRequest, streamID int) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return converseDoneMsg{streamID: streamID, err: rpc.ErrUnavailable}
		}
		ch := make(chan converseStreamPacket, 32)
		go func() {
			defer close(ch)
			resp, err := client.ConverseStream(parent, req, func(ev *vraxterv1.ConverseProgressEvent) error {
				select {
				case ch <- converseStreamPacket{event: ev}:
					return nil
				case <-parent.Done():
					return parent.Err()
				}
			})
			ch <- converseStreamPacket{resp: resp, err: err, done: true}
		}()
		return converseStreamStartedMsg{streamID: streamID, ch: ch}
	}
}

func startResolvePlanCmd(parent context.Context, client *rpc.Client, sessionID, planID string, approved bool, streamID int) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return converseDoneMsg{streamID: streamID, err: rpc.ErrUnavailable}
		}
		ch := make(chan converseStreamPacket, 32)
		go func() {
			defer close(ch)
			resp, err := client.ResolvePlan(parent, sessionID, planID, approved, func(ev *vraxterv1.ConverseProgressEvent) error {
				select {
				case ch <- converseStreamPacket{event: ev}:
					return nil
				case <-parent.Done():
					return parent.Err()
				}
			})
			ch <- converseStreamPacket{resp: resp, err: err, done: true}
		}()
		return converseStreamStartedMsg{streamID: streamID, ch: ch}
	}
}

func waitConversePacketCmd(streamID int, ch <-chan converseStreamPacket, startedAt time.Time) tea.Cmd {
	return func() tea.Msg {
		pkt, ok := <-ch
		if !ok {
			return converseDoneMsg{streamID: streamID, latencyMS: time.Since(startedAt).Milliseconds()}
		}
		if pkt.done {
			return converseDoneMsg{
				streamID:  streamID,
				resp:      pkt.resp,
				err:       pkt.err,
				latencyMS: time.Since(startedAt).Milliseconds(),
			}
		}
		return converseProgressMsg{streamID: streamID, event: pkt.event, ch: ch}
	}
}

func resolveApprovalCmd(parent context.Context, client *rpc.Client, id, nonce, decision, reason string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return approvalResolvedMsg{approvalID: id, decision: decision, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		defer cancel()
		resp, err := client.ResolveApproval(ctx, id, nonce, decision, reason)
		return approvalResolvedMsg{approvalID: id, decision: decision, resp: resp, err: err}
	}
}

func verifyAuditCmd(parent context.Context, client *rpc.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return auditVerifiedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		resp, err := client.VerifyChain(ctx)
		return auditVerifiedMsg{resp: resp, err: err}
	}
}

func queryBlastRadiusCmd(parent context.Context, client *rpc.Client, rootNode string, maxDepth int) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return blastRadiusMsg{rootNode: rootNode, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		res, err := client.QueryBlastRadius(ctx, rootNode, maxDepth)
		return blastRadiusMsg{rootNode: rootNode, result: res, err: err}
	}
}

func createSessionCmd(parent context.Context, client *rpc.Client, title string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return sessionLoadedMsg{created: true, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		sess, err := client.CreateSession(ctx, title, "", 100, 24*time.Hour)
		return sessionLoadedMsg{session: sess, created: true, err: err}
	}
}

func loadSessionCmd(parent context.Context, client *rpc.Client, sessionID string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return sessionLoadedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		sess, err := client.GetSession(ctx, sessionID, 50)
		return sessionLoadedMsg{session: sess, err: err}
	}
}

func inspectSkillCmd(parent context.Context, client *rpc.Client, name string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return skillInspectedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		info, err := client.InspectSkill(ctx, name)
		return skillInspectedMsg{skill: info, err: err}
	}
}

// parseConfigTelemetry decodes read-only telemetry hints from GetConfigResponse.ConfigJson.
func parseConfigTelemetry(raw []byte, dst *telemetryMetrics) {
	if len(raw) == 0 || dst == nil {
		return
	}
	var parsed struct {
		Cognitive struct {
			Enabled           bool   `json:"enabled"`
			Provider          string `json:"provider"`
			Model             string `json:"model"`
			TokenWindowBudget int    `json:"token_window_budget"`
			BaseURL           string `json:"base_url"`
		} `json:"cognitive"`
		Security struct {
			AirgapMode bool `json:"airgap_mode"`
			RBAC       struct {
				Bindings []struct {
					PrincipalID string `json:"principal_id"`
					Role        string `json:"role"`
				} `json:"bindings"`
			} `json:"rbac"`
		} `json:"security"`
		License struct {
			Status string `json:"status"`
		} `json:"license"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return
	}
	if parsed.Cognitive.TokenWindowBudget > 0 {
		dst.TokensMax = parsed.Cognitive.TokenWindowBudget
	}
	if parsed.Cognitive.Enabled {
		dst.Mode = "cognitive"
		dst.Provider = parsed.Cognitive.Provider
		dst.Model = parsed.Cognitive.Model
	} else {
		dst.Mode = "fast"
	}
	switch {
	case parsed.Security.AirgapMode:
		dst.IsolationMode = "AIRGAP: STRICT"
	case strings.Contains(parsed.Cognitive.BaseURL, "127.0.0.1") || strings.Contains(parsed.Cognitive.BaseURL, "192.168.") || strings.Contains(parsed.Cognitive.BaseURL, "10."):
		dst.IsolationMode = "LOCAL_LAN"
	default:
		dst.IsolationMode = "HYBRID"
	}
	if strings.TrimSpace(parsed.License.Status) != "" {
		dst.LicenseStatus = strings.TrimSpace(parsed.License.Status)
	}
	if len(parsed.Security.RBAC.Bindings) > 0 {
		dst.RBACBindings = make([]rbacBindingView, 0, len(parsed.Security.RBAC.Bindings))
		for _, b := range parsed.Security.RBAC.Bindings {
			dst.RBACBindings = append(dst.RBACBindings, rbacBindingView{
				PrincipalID: b.PrincipalID,
				Role:        b.Role,
			})
		}
	}
}

func applyTelemetryDetails(ev *vraxterv1.TelemetryEvent, dst *telemetryMetrics) {
	if ev == nil || dst == nil || len(ev.GetDetailsJson()) == 0 {
		return
	}
	var d struct {
		TokensUsed  int    `json:"tokens_used"`
		TokensDelta int    `json:"tokens_delta"`
		FastQueue   *int   `json:"fast_queue"`
		SlowQueue   *int   `json:"slow_queue"`
		LedgerSeq   uint64 `json:"ledger_seq"`
		Fuel        uint64 `json:"fuel_consumed"`
		PeakMem     uint64 `json:"peak_memory_bytes"`
	}
	if err := json.Unmarshal(ev.GetDetailsJson(), &d); err != nil {
		return
	}
	if d.TokensUsed > 0 {
		dst.TokensUsed = d.TokensUsed
	} else if d.TokensDelta > 0 {
		dst.TokensUsed += d.TokensDelta
	}
	if d.FastQueue != nil {
		dst.FastQueueDepth = *d.FastQueue
	}
	if d.SlowQueue != nil {
		dst.SlowQueueDepth = *d.SlowQueue
	}
	if d.LedgerSeq > dst.LedgerSeq {
		dst.LedgerSeq = d.LedgerSeq
	}
	if d.Fuel > 0 {
		dst.LastFuelConsumed = d.Fuel
	}
	if d.PeakMem > dst.PeakWasmMemBytes {
		dst.PeakWasmMemBytes = d.PeakMem
	}
}
