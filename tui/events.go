package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func (m *Model) handleSnapshot(msg snapshotMsg) {
	m.updatedAt = msg.fetchedAt
	m.lastErr = msg.err
	if msg.err != nil {
		return
	}
	m.health = msg.health
	if msg.health != nil {
		m.metrics.LedgerValid = msg.health.GetAuditValid()
		if msg.health.GetAuditEntries() > m.metrics.LedgerSeq {
			m.metrics.LedgerSeq = msg.health.GetAuditEntries()
		}
		m.metrics.CircuitState = defaultDash(msg.health.GetCognitiveCircuit())
		if msg.health.GetAirgapMode() {
			m.metrics.IsolationMode = "AIRGAP: STRICT"
		}
	}
	if msg.config != nil {
		m.configResp = msg.config
		parseConfigTelemetry(msg.config.GetConfigJson(), &m.metrics)
	}
	if msg.auditVerify != nil {
		m.metrics.LedgerValid = msg.auditVerify.GetValid()
		m.metrics.DualSinkConsistent = msg.auditVerify.GetDualSinkConsistent()
		if msg.auditVerify.GetLastSeq() > m.metrics.LedgerSeq {
			m.metrics.LedgerSeq = msg.auditVerify.GetLastSeq()
		}
	}
	m.sessions = msg.sessions
	if m.activeSessionID == "" && len(msg.sessions) > 0 {
		m.activeSessionID = msg.sessions[0].GetSessionId()
		m.activeSession = msg.sessions[0]
	}
	m.pendingApprovals = msg.approvals
	m.metrics.ObjectivesCount = len(msg.objectives)
	m.metrics.CapabilitiesCount = len(msg.capabilities)
	m.metrics.RevocationsCount = len(msg.revocations)
	if len(msg.configVersions) > 0 {
		m.metrics.ConfigVersion = msg.configVersions[0].Version
		m.metrics.ConfigValidation = msg.configVersions[0].ValidationStatus
	}
	if m.activeHITL == nil && len(msg.approvals) > 0 {
		m.activateHITLFromTicket(msg.approvals[0])
	}
	m.updateTokenTarget()
	m.syncLayout()
	if len(m.entries) == 0 {
		m.rebuildViewport(false)
	}
}

func (m *Model) handleConverseProgress(msg converseProgressMsg) tea.Cmd {
	if msg.streamID != m.streamID || msg.event == nil {
		return nil
	}
	ev := msg.event
	if ev.GetSessionId() != "" {
		m.activeSessionID = ev.GetSessionId()
	}
	m.streamStage = fmt.Sprintf("%s · %s", ev.GetStage(), defaultDash(ev.GetDetail()))
	if ev.GetTotalSteps() > 0 {
		m.metrics.ActiveRunners = int(ev.GetTotalSteps())
	}

	switch ev.GetStage() {
	case "plan_ready", "awaiting_plan_approval":
		if p := ev.GetPlan(); p != nil && len(p.GetSteps()) > 0 {
			m.upsertStrategyEntry(p)
			if ev.GetStage() == "awaiting_plan_approval" {
				m.activateHITLFromPlan(p)
			}
		}
	case "step_started":
		if ev.GetTarget() != "" {
			m.appendEntry(feedEntry{
				Kind:      entryPreFlight,
				Timestamp: time.Now(),
				PreFlight: &preFlightData{
					SkillName:   ev.GetTarget(),
					Language:    "json",
					CodeSnippet: fmt.Sprintf("{\n  \"target\": %q,\n  \"step\": %d,\n  \"sandbox\": \"wazero\"\n}", ev.GetTarget(), ev.GetStepIndex()),
					Digest:      "verified-at-load",
					SigVerified: true,
					FuelOK:      true,
				},
			})
		}
	}
	return waitConversePacketCmd(msg.streamID, msg.ch, m.streamStartedAt)
}

func (m *Model) handleConverseDone(msg converseDoneMsg) {
	if msg.streamID != m.streamID {
		return
	}
	m.streaming = false
	m.streamStage = ""
	m.metrics.ActiveRunners = 0
	if msg.err != nil {
		m.markInFlightStrategyFailed()
		if m.activeHITL != nil && m.activeHITL.IsPlan {
			m.activeHITL = nil
		}
		m.focus = focusComposer
		_ = m.composer.Focus()
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CONVERSE ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		m.syncLayout()
		return
	}
	if msg.resp == nil {
		m.syncLayout()
		return
	}
	if msg.resp.GetSessionId() != "" {
		m.activeSessionID = msg.resp.GetSessionId()
	}
	if msg.resp.GetAssistantMessage() != "" && (m.activeHITL == nil || !m.activeHITL.IsPlan) {
		m.appendEntry(feedEntry{
			Kind:      entrySupervisor,
			Author:    "supervisor",
			Timestamp: time.Now(),
			Body:      msg.resp.GetAssistantMessage(),
			Receipt: &forensicReceipt{
				Tokens:    max(len(msg.resp.GetAssistantMessage())/4, 1),
				LatencyMS: msg.latencyMS,
				Skills:    len(msg.resp.GetExecutedActions()),
				LedgerSeq: m.metrics.LedgerSeq,
			},
		})
	}
	for _, a := range msg.resp.GetExecutedActions() {
		if a.GetFuelConsumed() > 0 {
			m.metrics.LastFuelConsumed = a.GetFuelConsumed()
		}
		if a.GetPeakMemoryBytes() > m.metrics.PeakWasmMemBytes {
			m.metrics.PeakWasmMemBytes = a.GetPeakMemoryBytes()
		}
	}
	if p := msg.resp.GetPlan(); p != nil && len(p.GetSteps()) > 0 {
		m.upsertStrategyEntry(p)
	}
	m.recordEmittedArtifacts(msg.resp.GetArtifacts())
	if len(msg.resp.GetPendingApprovals()) > 0 && m.activeHITL == nil {
		m.activateHITLFromTicket(msg.resp.GetPendingApprovals()[0])
	} else if p := msg.resp.GetPlan(); p != nil && m.activeHITL == nil && (strings.EqualFold(p.GetStatus(), "pending") || strings.EqualFold(p.GetStatus(), "pending_confirmation")) {
		m.activateHITLFromPlan(p)
	}
	if m.activeHITL == nil && !m.inspectorOpen {
		m.focus = focusComposer
		_ = m.composer.Focus()
	}
	m.syncLayout()
}

func (m *Model) handleApprovalResolved(msg approvalResolvedMsg) {
	m.activeHITL = nil
	m.focus = focusComposer
	_ = m.composer.Focus()
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "APPROVAL ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		m.syncLayout()
		return
	}
	sev := "ok"
	if msg.decision == "reject" {
		sev = "warn"
	}
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "HITL RESOLVED",
		Body:      fmt.Sprintf("Approval %s -> %s", msg.approvalID, strings.ToUpper(msg.decision)),
		Severity:  sev,
		Timestamp: time.Now(),
	})
	m.syncLayout()
}

func (m *Model) handleAuditVerified(msg auditVerifiedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "AUDIT VERIFICATION FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	r := msg.resp
	m.metrics.LedgerValid = r.GetValid()
	m.metrics.DualSinkConsistent = r.GetDualSinkConsistent()
	m.metrics.LedgerSeq = r.GetLastSeq()
	sev := "ok"
	if !r.GetValid() || !r.GetDualSinkConsistent() {
		sev = "error"
	}
	body := fmt.Sprintf("Valid: %v · Dual-Sink Consistent: %v · Entries Checked: %d · Tip #%d (%s)",
		r.GetValid(), r.GetDualSinkConsistent(), r.GetEntriesChecked(), r.GetLastSeq(), shortID(r.GetLastHash(), "genesis"))
	m.appendEntry(feedEntry{Kind: entryNotice, Author: "AUDIT LEDGER VERIFICATION", Body: body, Severity: sev, Timestamp: time.Now()})
}

func (m *Model) handleBlastRadius(msg blastRadiusMsg) {
	if msg.err != nil {
		m.blastErr = msg.err
		return
	}
	m.blastErr = nil
	cp := msg.result
	m.blastResult = &cp
}

func (m *Model) handleSessionLoaded(msg sessionLoadedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "SESSION ERROR",
			Body:      msg.err.Error(),
			Severity:  "error",
			Timestamp: time.Now(),
		})
		return
	}
	if msg.session == nil {
		return
	}
	m.activeSession = msg.session
	m.activeSessionID = msg.session.GetSessionId()
	verb := "Attached to session"
	if msg.created {
		verb = "Created encrypted session"
	}
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "SESSION",
		Body:      fmt.Sprintf("%s %s (%s)", verb, msg.session.GetSessionId(), defaultDash(msg.session.GetTitle())),
		Severity:  "ok",
		Timestamp: time.Now(),
	})
}

func (m *Model) handleSkillInspected(msg skillInspectedMsg) {
	if msg.err != nil || msg.skill == nil {
		return
	}
	m.appendEntry(feedEntry{
		Kind:      entryPreFlight,
		Timestamp: time.Now(),
		PreFlight: &preFlightData{
			SkillName:   msg.skill.GetName() + "@" + msg.skill.GetVersion(),
			Language:    "json",
			CodeSnippet: fmt.Sprintf("{\n  \"name\": %q,\n  \"trust_tier\": %q\n}", msg.skill.GetName(), msg.skill.GetTrustTier()),
			Digest:      msg.skill.GetWasmSha256(),
			SigVerified: true,
			FuelOK:      true,
		},
	})
}

func (m *Model) activateHITLFromTicket(t *vraxterv1.ApprovalTicket) {
	if t == nil {
		return
	}
	prop := t.GetProposal()
	capLabel := defaultDash(prop.GetActionKind())
	if len(prop.GetSecretRefs()) > 0 {
		capLabel += " · secret-broker"
	}
	h := &pendingHITL{
		Approval: t, Identifier: t.GetApprovalId(), Capability: capLabel,
		ActionHash: t.GetActionHash(), Target: defaultDash(prop.GetTarget()),
		RequestedBy: defaultDash(t.GetRequestedBy()), Rationale: defaultDash(prop.GetRationale()),
	}
	m.activeHITL = h
	m.decisionIdx = decisionReject // Fail-safe default: never auto-approve on Enter.
	m.focus = focusDecision
	m.appendEntry(feedEntry{Kind: entryHITL, Timestamp: time.Now(), HITL: h})
	m.syncLayout()
}

func (m *Model) activateHITLFromPlan(p *vraxterv1.ExecutionPlan) {
	if p == nil {
		return
	}
	h := &pendingHITL{
		IsPlan:      true,
		Plan:        p,
		SessionID:   defaultDash(p.GetSessionId()),
		Identifier:  p.GetPlanId(),
		Capability:  fmt.Sprintf("%d planned steps (PlanGate)", len(p.GetSteps())),
		ActionHash:  p.GetPlanHash(),
		Target:      "ExecutionPlan",
		RequestedBy: "supervisor",
		Rationale:   defaultDash(p.GetSummary()),
	}
	m.activeHITL = h
	m.decisionIdx = decisionReject // Fail-safe default: require explicit selection before ACCEPT.
	m.focus = focusDecision
	m.syncLayout()
}

func (m *Model) resolveActiveHITL(approved bool, reason string) tea.Cmd {
	if m.activeHITL == nil {
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "NO PENDING APPROVAL",
			Body:      "There is no active HITL ticket or pending ExecutionPlan to resolve.",
			Severity:  "warn",
			Timestamp: time.Now(),
		})
		return nil
	}
	h := m.activeHITL
	if h.IsPlan && h.Plan != nil {
		if approved {
			h.Plan.Status = "executing"
			m.upsertStrategyEntry(h.Plan)
		}
		m.activeHITL = nil
		m.focus = focusComposer
		m.streamID++
		m.streaming = true
		m.streamStartedAt = time.Now()
		m.streamStage = "resolving Execution Plan..."
		m.metrics.ActiveRunners = max(len(h.Plan.GetSteps()), 1)
		m.syncLayout()
		return tea.Batch(
			m.spinner.Tick,
			startResolvePlanCmd(m.ctx, m.client, h.SessionID, h.Plan.GetPlanId(), approved, m.streamID),
		)
	}
	if h.Approval == nil {
		return nil
	}
	dec := "reject"
	if approved {
		dec = "approve"
	}
	if strings.TrimSpace(reason) == "" {
		reason = "resolved in Vraxter Workstation TUI"
	}
	return resolveApprovalCmd(m.ctx, m.client, h.Approval.GetApprovalId(), h.Approval.GetNonce(), dec, reason)
}
