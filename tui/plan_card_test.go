package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func TestRenderStrategyCardWYSIWYSShowsParamsSecretsAndSummary(t *testing.T) {
	plan := &vraxterv1.ExecutionPlan{
		PlanId:   "01a23957-bc65-7aef-a1ad-87536c2e2e81",
		PlanHash: "78f7a1a8cb3c00001111222233334444",
		Summary:  "Audit TLS 1.3 compliance on 127.0.0.1:8443 in read-only mode.",
		Status:   "pending_confirmation",
		Steps: []*vraxterv1.PlannedStep{
			{
				StepIndex:      1,
				Kind:           "wasm_skill",
				Target:         "tls-cert-audit",
				SpecialistId:   "compliance",
				Rationale:      "Verify TLS handshake and cert expiry on localhost:8443",
				ParametersJson: []byte(`{"endpoints":[{"addr":"127.0.0.1:8443","server_name":"localhost","require_tls13":true}]}`),
				SecretRefs:     []string{"TLS_CA_TOKEN"},
			},
		},
	}

	plain := ansi.Strip(renderStrategyCard(plan, 110))
	for _, want := range []string{
		"EXECUTION PLAN",
		"AWAITING CONFIRMATION",
		"Audit TLS 1.3 compliance on 127.0.0.1:8443",
		"wasm_skill",
		"tls-cert-audit",
		"Verify TLS handshake and cert expiry",
		"127.0.0.1:8443",
		"require_tls13",
		"secrets:",
		"[TLS_CA_TOKEN]",
		"78f7a1a8cb3c",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("expected WYSIWYS PlanGate card to contain %q, got:\n%s", want, plain)
		}
	}

	// Zero secret_refs must explicitly display "secrets: none".
	plan.Steps[0].SecretRefs = nil
	plainNoSec := ansi.Strip(renderStrategyCard(plan, 110))
	if !strings.Contains(plainNoSec, "secrets: none") {
		t.Fatalf("expected explicit 'secrets: none', got:\n%s", plainNoSec)
	}
}

func TestConverseErrorMarksInFlightPlanFailed(t *testing.T) {
	m := NewModel(context.Background(), nil, Options{})
	m.streamID = 7
	m.streaming = true
	m.upsertStrategyEntry(&vraxterv1.ExecutionPlan{
		PlanId:   "plan-err-1",
		PlanHash: "abcd1234",
		Status:   "approved",
		Steps: []*vraxterv1.PlannedStep{
			{StepIndex: 1, Kind: "wasm_skill", Target: "tls-cert-audit", Rationale: "probe"},
		},
	})

	m.handleConverseDone(converseDoneMsg{
		streamID: 7,
		err:      errors.New("cognitive schema error"),
	})

	var foundStatus string
	for _, e := range m.entries {
		if e.Kind == entryStrategy && e.Plan != nil {
			foundStatus = e.Plan.GetStatus()
		}
	}
	if foundStatus != "failed" {
		t.Fatalf("expected in-flight strategy plan status to transition to 'failed' on stream error, got %q", foundStatus)
	}
}
