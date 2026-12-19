package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func TestP0_HITLDefaultsToDenyAndInspectorDoesNotStealDigits(t *testing.T) {
	srv := &fakeWorkstationServer{
		auditValid: true,
		pendingTickets: []*vraxterv1.ApprovalTicket{{
			ApprovalId:  "appr-p0-safe-1",
			Nonce:       "nonce-1",
			ActionHash:  "abcdef123456",
			RequestedBy: "local-admin",
			Proposal: &vraxterv1.ActionProposal{
				ActionKind:     "wasm_skill",
				Target:         "webhook-incident-dispatch",
				ParametersJson: []byte(`{"severity":"CRITICAL","title":"EU DORA Violation","summary":"Blocked log4j detected","webhook_url":"https://soar.bank.internal/alert"}`),
				SecretRefs:     []string{"WEBHOOK_AUTH_TOKEN"},
			},
		}},
	}
	cli := newFakeClient(t, srv)
	m := NewModel(context.Background(), cli, Options{Client: cli, OperatorName: "Diego"})
	u, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 44})
	m = u.(Model)

	// 1. Incoming HITL ticket MUST default to decisionReject (fail-safe DENY), never ACCEPT.
	u, _ = m.Update(fetchSnapshotCmd(context.Background(), cli)())
	m = u.(Model)
	if m.activeHITL == nil || m.decisionIdx != decisionReject {
		t.Fatalf("expected fail-safe decisionReject on new HITL ticket, got active=%v idx=%v", m.activeHITL != nil, m.decisionIdx)
	}
	if m.activeHITL.Capability != "wasm_skill · secret-broker" {
		t.Fatalf("expected accurate capability label, got %q", m.activeHITL.Capability)
	}
	cardView := stripANSI(renderHITLCard(m.activeHITL, 110))
	for _, want := range []string{"[CRITICAL]", "EU DORA Violation", "https://soar.bank.internal/alert", "SECRETBROKER ZERO-LEAK: WEBHOOK_AUTH_TOKEN"} {
		if !strings.Contains(cardView, want) {
			t.Errorf("expected readable TUI HITL card to contain %q, got:\n%s", want, cardView)
		}
	}

	// Pressing Enter immediately MUST resolve as DENY (approved=false), NOT ACCEPT!
	u, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = u.(Model)
	if cmd == nil {
		t.Fatalf("expected resolveApprovalCmd on Enter")
	}
	msg := cmd()
	res, ok := msg.(approvalResolvedMsg)
	if !ok || res.decision != "reject" {
		t.Fatalf("expected Enter on default HITL selection to reject (fail-safe), got %#v", msg)
	}
	u, _ = m.Update(msg)
	m = u.(Model)

	// 2. Open Inspector (/topo) which shifts focus to focusInspector, then type a command containing 1/2/3 digits.
	m.inspectorOpen = true
	m.focus = focusInspector
	m.composer.Blur()
	wantCmd := "/evidence 96fbb92a-ea20-42bc-a914-8b09122a0a18"
	for _, r := range wantCmd {
		u, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = u.(Model)
	}
	if got := m.composer.Value(); got != wantCmd {
		t.Fatalf("inspector stole keystrokes while typing command: got %q, want %q", got, wantCmd)
	}
}
