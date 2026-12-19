package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

type autocompleteItem struct {
	Token       string
	Description string
	Insert      string
}

var slashCatalog = []autocompleteItem{
	{Token: "/help", Description: "Show command & keyboard shortcut overlay", Insert: "/help"},
	{Token: "/?", Description: "Show command & keyboard shortcut overlay", Insert: "/?"},
	{Token: "/plan", Description: "Generate signed Execution Plan (PlanGate)", Insert: "/plan "},
	{Token: "/approve", Description: "Approve active HITL ticket or pending ExecutionPlan", Insert: "/approve"},
	{Token: "/accept", Description: "Alias for /approve", Insert: "/accept"},
	{Token: "/reject", Description: "Reject active HITL ticket or pending ExecutionPlan", Insert: "/reject"},
	{Token: "/deny", Description: "Alias for /reject", Insert: "/deny"},
	{Token: "/audit", Description: "Verify Ed25519 ledger chain (or /audit query [kind])", Insert: "/audit"},
	{Token: "/topo", Description: "Open [1] TOPO inspector & query Blast Radius", Insert: "/topo "},
	{Token: "/skills", Description: "List verified WASM skills loaded in active scope", Insert: "/skills"},
	{Token: "/capabilities", Description: "List discoverable CapabilityRegistry entries (P1)", Insert: "/capabilities"},
	{Token: "/objectives", Description: "List persistent Objectives & workflow statuses (P1)", Insert: "/objectives"},
	{Token: "/run", Description: "Run a WASM skill directly without LLM (/run <skill> [json])", Insert: "/run "},
	{Token: "/evidence", Description: "Export signed forensic EvidenceBundle (/evidence <obj-id>)", Insert: "/evidence "},
	{Token: "/resume", Description: "Resume paused HITL/recovered Objective (/resume <obj-id>)", Insert: "/resume "},
	{Token: "/abort", Description: "Abort a non-terminal Objective (/abort <obj-id> [reason])", Insert: "/abort "},
	{Token: "/config-history", Description: "Show canonical versioned config history (P2)", Insert: "/config-history"},
	{Token: "/config-diff", Description: "Show canonical config diff (/config-diff <v1> <v2>)", Insert: "/config-diff "},
	{Token: "/config-rollback", Description: "Roll back to canonical version (/config-rollback <v> [reason])", Insert: "/config-rollback "},
	{Token: "/revocations", Description: "List active persistent revocations (P2)", Insert: "/revocations"},
	{Token: "/revoke", Description: "Revoke principal/cert/key/session (/revoke <kind> <subject> [reason])", Insert: "/revoke "},
	{Token: "/playbooks", Description: "Search offline FTS5 verified runbooks", Insert: "/playbooks "},
	{Token: "/promote", Description: "Close & promote active session to a verified Playbook", Insert: "/promote "},
	{Token: "/artifacts", Description: "List SHA-256 artifacts emitted in this session", Insert: "/artifacts"},
	{Token: "/session", Description: "Attach to an existing collaborative session by ID", Insert: "/session "},
	{Token: "/new", Description: "Create a new encrypted session via SessionService", Insert: "/new "},
	{Token: "/copy", Description: "Copy latest Vraxter output (or /copy code) to clipboard", Insert: "/copy"},
	{Token: "/clear", Description: "Clear local transcript view", Insert: "/clear"},
	{Token: "/quit", Description: "Disconnect and exit Vraxter Workstation", Insert: "/quit"},
	{Token: "/exit", Description: "Disconnect and exit Vraxter Workstation", Insert: "/exit"},
}

var specialistCatalog = []autocompleteItem{
	{Token: "@supervisor", Description: "Primary Vraxter cognitive orchestrator", Insert: "@supervisor "},
	{Token: "@sentinel", Description: "Network perimeter & drift specialist", Insert: "@sentinel "},
	{Token: "@compliance", Description: "Read-only TLS/SOC2/DORA compliance specialist", Insert: "@compliance "},
	{Token: "@auditor", Description: "Forensic ledger & Ed25519 chain verifier", Insert: "@auditor "},
	{Token: "@topology", Description: "TopologyStore & Blast Radius analyst", Insert: "@topology "},
}

// filterAutocomplete computes matching /slash or @specialist suggestions from composer text.
func filterAutocomplete(input string) []autocompleteItem {
	trimmed := strings.TrimLeft(input, " \t")
	if trimmed == "" || strings.Contains(trimmed, "\n") {
		return nil
	}
	if strings.HasPrefix(trimmed, "/") && !strings.Contains(trimmed, " ") {
		q := strings.ToLower(trimmed)
		var out []autocompleteItem
		for _, item := range slashCatalog {
			if strings.HasPrefix(strings.ToLower(item.Token), q) {
				out = append(out, item)
			}
		}
		return out
	}
	// Check trailing @mention token
	lastSpace := strings.LastIndexAny(input, " \t\n")
	tail := input[lastSpace+1:]
	if strings.HasPrefix(tail, "@") {
		q := strings.ToLower(tail)
		var out []autocompleteItem
		for _, item := range specialistCatalog {
			if strings.HasPrefix(strings.ToLower(item.Token), q) {
				out = append(out, item)
			}
		}
		return out
	}
	return nil
}

// applyAutocomplete replaces the active /cmd or trailing @mention token with item.Insert.
func applyAutocomplete(input string, item autocompleteItem) string {
	trimmed := strings.TrimLeft(input, " \t")
	if strings.HasPrefix(trimmed, "/") && !strings.Contains(trimmed, " ") {
		return item.Insert
	}
	lastSpace := strings.LastIndexAny(input, " \t\n")
	if lastSpace < 0 {
		return item.Insert
	}
	return input[:lastSpace+1] + item.Insert
}

// dispatchInput routes either a native /slash command or a conversational prompt.
func (m *Model) dispatchInput(raw string) tea.Cmd {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil
	}
	m.appendEntry(feedEntry{
		Kind:      entryUser,
		Author:    m.operatorName,
		Timestamp: time.Now(),
		Body:      text,
	})

	if !strings.HasPrefix(text, "/") {
		return m.beginConverse(text, "auto")
	}

	fields := strings.Fields(text)
	cmd := strings.ToLower(fields[0])
	arg := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))

	switch cmd {
	case "/help", "/?":
		m.appendEntry(feedEntry{Kind: entryHelp, Timestamp: time.Now()})
		return nil
	case "/copy":
		codeOnly := strings.EqualFold(strings.TrimSpace(arg), "code")
		txt := m.latestAssistantText(codeOnly)
		if txt == "" {
			m.setCopyToast("Nothing to copy yet")
			return nil
		}
		return copyToClipboardCmd(txt)
	case "/clear":
		m.entries = nil
		m.rebuildViewport(true)
		return nil
	case "/quit", "/exit":
		m.quitting = true
		return tea.Quit
	case "/audit":
		if strings.HasPrefix(strings.ToLower(arg), "query") {
			kind := strings.TrimSpace(arg[len("query"):])
			return queryAuditCmd(m.ctx, m.client, kind, 15)
		}
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "AUDIT LEDGER",
			Body:      "Running AuditService.VerifyChain across SQLite WAL and rotating JSONL mirror...",
			Severity:  "info",
			Timestamp: time.Now(),
		})
		return verifyAuditCmd(m.ctx, m.client)
	case "/skills":
		return listSkillsCmd(m.ctx, m.client)
	case "/playbooks", "/playbook":
		q := strings.TrimSpace(arg)
		if strings.HasPrefix(strings.ToLower(q), "search ") {
			q = strings.TrimSpace(q[len("search "):])
		}
		return searchPlaybooksCmd(m.ctx, m.client, q, 10)
	case "/promote":
		if m.activeSessionID == "" {
			m.appendEntry(feedEntry{Kind: entryNotice, Author: "NO ACTIVE SESSION", Body: "Attach or create a session before running /promote.", Severity: "warn", Timestamp: time.Now()})
			return nil
		}
		return promoteSessionCmd(m.ctx, m.client, m.activeSessionID, arg)
	case "/artifacts":
		return m.listArtifactsNotice()
	case "/topo":
		m.inspectorOpen = true
		m.inspectorTab = tabTopo
		m.focus = focusInspector
		root := strings.TrimSpace(arg)
		if strings.HasPrefix(strings.ToLower(root), "blast ") {
			root = strings.TrimSpace(root[len("blast "):])
		}
		if root == "" {
			root = "edge-gw-01"
		}
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "TOPOLOGY",
			Body:      fmt.Sprintf("Querying TopologyStore Blast Radius for root node %q (maxDepth=3)...", root),
			Severity:  "info",
			Timestamp: time.Now(),
		})
		m.syncLayout()
		return queryBlastRadiusCmd(m.ctx, m.client, root, 3)
	case "/plan":
		if arg == "" {
			m.appendEntry(feedEntry{
				Kind:      entryNotice,
				Author:    "USAGE",
				Body:      "Provide a task: /plan <task description>",
				Severity:  "warn",
				Timestamp: time.Now(),
			})
			return nil
		}
		return m.beginConverse(arg, "plan_first")
	case "/approve", "/accept":
		return m.resolveActiveHITL(true, arg)
	case "/reject", "/deny":
		return m.resolveActiveHITL(false, arg)
	case "/new":
		title := arg
		if title == "" {
			title = "Workstation Session"
		}
		return createSessionCmd(m.ctx, m.client, title)
	case "/session":
		if arg == "" {
			return m.listSessionsNotice()
		}
		return loadSessionCmd(m.ctx, m.client, arg)
	default:
		if handled, p2Cmd := m.dispatchP2Slash(cmd, arg); handled {
			return p2Cmd
		}
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "UNKNOWN COMMAND",
			Body:      fmt.Sprintf("Unrecognized slash command %q. Run /help to inspect available commands.", cmd),
			Severity:  "warn",
			Timestamp: time.Now(),
		})
		return nil
	}
}

func (m *Model) listSessionsNotice() tea.Cmd {
	if len(m.sessions) == 0 {
		m.appendEntry(feedEntry{
			Kind:      entryNotice,
			Author:    "SESSIONS",
			Body:      "No sessions available in scope. Run /new <title> to create one.",
			Severity:  "info",
			Timestamp: time.Now(),
		})
		return nil
	}
	var lines []string
	for _, s := range m.sessions {
		lines = append(lines, fmt.Sprintf("• %s  [%s]  %s", s.GetSessionId(), s.GetStatus(), defaultDash(s.GetTitle())))
	}
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "ACTIVE SESSIONS",
		Body:      strings.Join(lines, "\n"),
		Severity:  "info",
		Timestamp: time.Now(),
	})
	return nil
}

func (m *Model) beginConverse(message, planMode string) tea.Cmd {
	m.streamID++
	m.streaming = true
	m.streamStartedAt = time.Now()
	m.streamStage = "dispatching ConverseStream..."
	m.metrics.ActiveRunners = 1
	req := &vraxterv1.ConverseRequest{
		SessionId: m.activeSessionID,
		Message:   message,
		PlanMode:  planMode,
	}
	return tea.Batch(
		m.spinner.Tick,
		startConverseStreamCmd(m.ctx, m.client, req, m.streamID),
	)
}
