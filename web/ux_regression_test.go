package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestConsoleUXRegressions(t *testing.T) {
	t.Parallel()

	jsBytes, err := fs.ReadFile(consoleAssets, "assets/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	js := string(jsBytes)

	cssBytes, err := fs.ReadFile(consoleAssets, "assets/app.css")
	if err != nil {
		t.Fatalf("read embedded app.css: %v", err)
	}
	css := string(cssBytes)

	htmlBytes, err := fs.ReadFile(consoleAssets, "assets/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(htmlBytes)

	// D-UX-3: Thinking spinner, Vraxter logo pulse, and composer lock in Ask Vraxter & Intelligence.
	for _, token := range []string{
		`id="llm-popup-submit"`,
	} {
		if !strings.Contains(html, token) {
			t.Errorf("index.html missing %q", token)
		}
	}
	for _, token := range []string{
		"renderThinkingTurn",
		"syncPopupComposerState",
		"intelSending",
		"llmPopupResolving",
		"chat-turn-thinking",
		"vx-logo-pulse",
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing thinking/lock token %q", token)
		}
	}
	for _, token := range []string{
		".vx-spinner",
		".chat-turn-thinking",
		".vx-logo-pulse",
		"@keyframes vxSpin",
	} {
		if !strings.Contains(css, token) {
			t.Errorf("app.css missing animation/style rule %q", token)
		}
	}

	// D-UX-4: SessionTurn proto field mapping & session-scoped PlanGate + circuit display.
	for _, token := range []string{
		"t.kind || t.role",
		"t.author_principal",
		"t.created_at_unix_ns",
		"llmPopupSessionId",
		"cognitive_circuit",
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing SessionTurn/session isolation token %q", token)
		}
	}

	// D-UX-5: PlanGate Base64 decoding and consistent English copy.
	for _, token := range []string{
		"decodeBase64UTF8",
		`"View details"`,
		`"Hide details"`,
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing PlanGate polish token %q", token)
		}
	}
	for _, forbidden := range []string{"Ver detalle", "Ocultar detalle"} {
		if strings.Contains(js, forbidden) {
			t.Errorf("app.js still contains mixed-language label %q", forbidden)
		}
	}

	// D-UX-1: Schema-driven JSON template auto-population for New Objective & Inspect/Test.
	for _, token := range []string{
		"buildSchemaTemplate",
		"skillInputTemplate",
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing schema template helper %q", token)
		}
	}

	// Safe Markdown & JSON syntax highlighting (zero external CDN, escape-first XSS-safe).
	for _, token := range []string{
		"function highlightJSON(",
		"function renderMarkdown(",
		"function renderInlineMD(",
		"md-body",
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing Markdown/JSON renderer token %q", token)
		}
	}
	for _, token := range []string{
		".md-body",
		".md-code-wrap",
		".json-key",
		".json-str",
		".json-num",
		".json-bool",
	} {
		if !strings.Contains(css, token) {
			t.Errorf("app.css missing Markdown/JSON style rule %q", token)
		}
	}

	// Executive Security Findings column fallbacks (control/rule_id/check_id + asset/defaultScope).
	for _, token := range []string{
		"function extractReportDefaultScope(",
		"f.control_id || f.control || f.rule_id || f.check_id",
		"f.resource || f.asset || f.document",
		"rep.defaultScope",
	} {
		if !strings.Contains(js, token) {
			t.Errorf("app.js missing Executive Findings fallback token %q", token)
		}
	}
}
