package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/theme"
)

// renderFeedEntry dispatches any timeline entry to its calibrated tactical surface.
func renderFeedEntry(e feedEntry, width int) string {
	switch e.Kind {
	case entryUser:
		return renderUserBlock(e, width)
	case entrySupervisor:
		return renderAssistantBlock(e, width, false)
	case entrySpecialist:
		return renderAssistantBlock(e, width, true)
	case entryStrategy:
		return renderStrategyCard(e.Plan, width)
	case entryPreFlight:
		return renderPreFlightCard(e.PreFlight, width)
	case entryHITL:
		return renderHITLCard(e.HITL, width)
	case entryHelp:
		return renderHelpCard(width)
	default:
		return renderNoticeCard(e.Author, e.Body, e.Severity, width)
	}
}

// renderUserBlock renders operator messages on UserBlockBg (#13161B) with a
// SapphireMid (#2C548E) left accent, highlighted /cmd and @specialist chips,
// and a right-aligned YOU // HH:MM:SS timestamp.
func renderUserBlock(e feedEntry, width int) string {
	innerW := max(width-4, 24)
	ts := e.Timestamp.Local().Format("15:04:05")
	stamp := lipgloss.NewStyle().Foreground(theme.Ash).Render("YOU // " + ts)
	prefix := lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true).Render("> ")

	lines := strings.Split(strings.TrimSpace(e.Body), "\n")
	if len(lines) == 0 {
		lines = []string{""}
	}
	firstLine := prefix + highlightInlineTokens(lines[0])
	header := joinHorizontalGap(firstLine, stamp, theme.HexUserBlockBg, innerW)
	outLines := []string{header}
	for _, extra := range lines[1:] {
		outLines = append(outLines, "  "+highlightInlineTokens(extra))
	}
	return leftAccent(strings.Join(outLines, "\n"), theme.HexUserBlockBg, theme.HexSapphireMid, width)
}

func highlightInlineTokens(line string) string {
	words := strings.Split(line, " ")
	ivory := lipgloss.NewStyle().Foreground(theme.Ivory)
	for i, w := range words {
		if (strings.HasPrefix(w, "/") || strings.HasPrefix(w, "@")) && len(w) > 1 {
			words[i] = pill(w, theme.HexCopperSpecular, theme.HexAutocompleteSelBg, true)
		} else {
			words[i] = ivory.Render(w)
		}
	}
	return strings.Join(words, " ")
}

// renderAssistantBlock renders Supervisor (VraxterBlockBg + CopperSpecular) or
// Specialist (SpecialistBlockBg + CopperMid) responses with Glamour+Chroma
// Markdown and a forensic provenance receipt in Ash (#868991).
func renderAssistantBlock(e feedEntry, width int, specialist bool) string {
	bgHex := theme.HexVraxterBlockBg
	accentHex := theme.HexCopperSpecular
	badgeText := `\/\/ VRAXTER SUPERVISOR`
	badgeFg := theme.HexCopperSpecular
	if specialist {
		bgHex = theme.HexSpecialistBlockBg
		accentHex = theme.HexCopperMid
		badgeText = "@" + strings.ToUpper(defaultDash(e.Author))
		badgeFg = theme.HexCopperLight
	}

	innerW := max(width-4, 24)
	hdrLeft := lipgloss.NewStyle().Foreground(lipgloss.Color(badgeFg)).Bold(true).Render(badgeText)
	hdrRight := lipgloss.NewStyle().Foreground(theme.Ash).Render(e.Timestamp.Local().Format("15:04:05"))
	hdr := joinHorizontalGap(hdrLeft, hdrRight, bgHex, innerW)

	body := renderMarkdown(e.Body, innerW)
	parts := []string{hdr}
	if body != "" {
		parts = append(parts, body)
	}
	if e.Receipt != nil {
		receipt := fmt.Sprintf("↳ %d tok · %dms · %d skills · Ledger #%d (Ed25519)",
			e.Receipt.Tokens, e.Receipt.LatencyMS, e.Receipt.Skills, e.Receipt.LedgerSeq)
		parts = append(parts, lipgloss.NewStyle().Foreground(theme.Ash).Render(receipt))
	}
	return leftAccent(strings.Join(parts, "\n"), bgHex, accentHex, width)
}

// renderStrategyCard renders the .VRX multi-phase PlanGate strategy grid.
func renderStrategyCard(plan *vraxterv1.ExecutionPlan, width int) string {
	if plan == nil {
		return ""
	}
	innerW := max(width-6, 36)
	title := lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).
		Render(`\/\/ VRAXTER SUPERVISOR // .VRX IMPLEMENTATION STRATEGY`)
	stColor := theme.HexLedAmber
	if strings.EqualFold(plan.GetStatus(), "approved") || strings.EqualFold(plan.GetStatus(), "completed") {
		stColor = theme.HexLedEmerald
	} else if strings.EqualFold(plan.GetStatus(), "rejected") {
		stColor = theme.HexLedCrimson
	}
	statusBadge := pill(strings.ToUpper(defaultDash(plan.GetStatus())), stColor, theme.HexTitaniumDark, true)
	header := joinHorizontalGap(title, statusBadge, theme.HexVraxterBlockBg, innerW)

	meta := lipgloss.NewStyle().Foreground(theme.Ash).Render(
		fmt.Sprintf("Plan %s · Hash %s · %s", shortID(plan.GetPlanId(), "-"), shortID(plan.GetPlanHash(), "-"), defaultDash(plan.GetSummary())),
	)

	steps := plan.GetSteps()
	cols := min(max(len(steps), 1), 3)
	colW := max((innerW-(cols-1)*2)/cols, 18)

	var phaseCols []string
	for i := 0; i < cols; i++ {
		phaseNum := fmt.Sprintf("PHASE %02d", i+1)
		pHdr := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render(phaseNum)
		var lines []string
		lines = append(lines, pHdr)
		if i < len(steps) {
			st := steps[i]
			spec := defaultDash(st.GetSpecialistId())
			lines = append(lines,
				lipgloss.NewStyle().Foreground(theme.Copper).Render("@"+spec),
				lipgloss.NewStyle().Foreground(theme.SapphireBright).Render("target: "+defaultDash(st.GetTarget())),
				lipgloss.NewStyle().Foreground(theme.Stone).Render("• "+defaultDash(st.GetRationale())),
			)
			if st.GetRequiresHitl() {
				lines = append(lines, pill("HITL GATE", theme.HexLedAmber, theme.HexSurfaceWarningBg, true))
			}
		} else {
			lines = append(lines, lipgloss.NewStyle().Foreground(theme.Ash).Render("No actions queued"))
		}
		phaseCols = append(phaseCols, lipgloss.NewStyle().Width(colW).Render(strings.Join(lines, "\n")))
	}
	grid := lipgloss.JoinHorizontal(lipgloss.Top, joinWithSpacer(phaseCols, "  ")...)
	content := strings.Join([]string{header, meta, "", grid}, "\n")
	return solidBox(content, theme.HexVraxterBlockBg, theme.HexCopperLineStrong, width, 2)
}

// renderPreFlightCard renders the Split Pre-Flight WASM/Wazero card with
// Chroma-highlighted code/manifest on the left and a deterministic checklist on the right.
func renderPreFlightCard(pf *preFlightData, width int) string {
	if pf == nil {
		return ""
	}
	innerW := max(width-6, 40)
	leftW := max(innerW*55/100, 22)
	rightW := max(innerW-leftW-2, 20)

	title := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).
		Render("WASM / WAZERO SANDBOX PRE-FLIGHT · " + defaultDash(pf.SkillName))

	codeCavity := renderCodeCavity(pf.CodeSnippet, pf.Language, leftW)

	sigBadge := pill("VERIFIED", theme.HexLedEmerald, theme.HexTitaniumDark, true)
	if !pf.SigVerified {
		sigBadge = pill("UNVERIFIED", theme.HexLedCrimson, theme.HexTitaniumDark, true)
	}
	fuelBadge := pill("SANDBOX PRE-FLIGHT OK", theme.HexLedEmerald, theme.HexTitaniumDark, true)
	if !pf.FuelOK {
		fuelBadge = pill("QUOTA REVIEW", theme.HexLedAmber, theme.HexSurfaceWarningBg, true)
	}

	checkLines := []string{
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("DETERMINISTIC CHECKLIST"),
		"",
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("01 · Bundle Digest"),
		lipgloss.NewStyle().Foreground(theme.Ash).Render("     sha256:" + shortID(pf.Digest, "pending")),
		"",
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("02 · Ed25519 Signature"),
		"     " + sigBadge,
		"",
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("03 · Wazero Fuel & QuotaFS"),
		"     " + fuelBadge,
	}
	rightCol := lipgloss.NewStyle().Width(rightW).Render(strings.Join(checkLines, "\n"))
	split := lipgloss.JoinHorizontal(lipgloss.Top, codeCavity, "  ", rightCol)
	return solidBox(title+"\n\n"+split, theme.HexTitaniumDark, theme.HexSapphireMid, width, 2)
}

// renderHITLCard renders the 3-column Enterprise Policy Manual Approval Card.
func renderHITLCard(h *pendingHITL, width int) string {
	if h == nil {
		return ""
	}
	innerW := max(width-6, 42)
	hdr := lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).
		Render("[LOCK] ENTERPRISE POLICY: MANUAL EXECUTION APPROVAL REQUIRED")
	colW := max((innerW-4)/3, 14)

	c1 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("SKILL / PLAN ID"),
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render(shortID(h.Identifier, "-")),
		lipgloss.NewStyle().Foreground(theme.Stone).Render("by " + defaultDash(h.RequestedBy)),
	}, "\n"))
	c2 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("WAZERO CAPABILITY SCOPE"),
		lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true).Render(defaultDash(h.Capability)),
		lipgloss.NewStyle().Foreground(theme.Stone).Render(defaultDash(h.Rationale)),
	}, "\n"))
	c3 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("ACTION HASH / TARGET"),
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(h.Target)),
		lipgloss.NewStyle().Foreground(theme.Ash).Render(shortID(h.ActionHash, "jcs-sha256")),
	}, "\n"))

	cols := lipgloss.JoinHorizontal(lipgloss.Top, c1, "  ", c2, "  ", c3)
	return solidBox(hdr+"\n\n"+cols, theme.HexApprovalCardBg, theme.HexLedAmber, width, 2)
}

func renderHelpCard(width int) string {
	title := lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).
		Render("VRAXTER WORKSTATION // COMMAND & SHORTCUT REFERENCE")
	cmdSt := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Width(20)
	descSt := lipgloss.NewStyle().Foreground(theme.Stone)
	rows := []string{
		title,
		"",
		cmdSt.Render("/help, /?") + descSt.Render("Show this command & keybinding reference"),
		cmdSt.Render("/plan <task>") + descSt.Render("Run ConverseStream in strict plan_first mode"),
		cmdSt.Render("/approve, /accept") + descSt.Render("Approve active HITL ticket or pending ExecutionPlan"),
		cmdSt.Render("/reject, /deny") + descSt.Render("Reject active HITL ticket or pending ExecutionPlan"),
		cmdSt.Render("/audit") + descSt.Render("Run live AuditService.VerifyChain dual-sink check"),
		cmdSt.Render("/topo [rootNode]") + descSt.Render("Focus [1] TOPO inspector & query Blast Radius"),
		cmdSt.Render("/session [id]") + descSt.Render("Load an existing collaborative session by ID"),
		cmdSt.Render("/new [title]") + descSt.Render("Create a fresh encrypted session via SessionService"),
		cmdSt.Render("/clear") + descSt.Render("Clear local transcript feed"),
		cmdSt.Render("/quit, /exit") + descSt.Render("Disconnect cleanly and exit workstation"),
		"",
		lipgloss.NewStyle().Foreground(theme.Ash).Render("Shortcuts: Ctrl+B Inspector · Ctrl+H Hero · Tab Focus · PgUp/PgDn Scroll · Shift+Enter/Ctrl+J Newline"),
	}
	return solidBox(strings.Join(rows, "\n"), theme.HexTitaniumDark, theme.HexCopperLineStrong, width, 2)
}

func renderNoticeCard(title, body, severity string, width int) string {
	accent := theme.HexSapphireBright
	bg := theme.HexTitaniumDark
	switch strings.ToLower(severity) {
	case "ok", "verified", "emerald":
		accent = theme.HexLedEmerald
	case "warn", "amber":
		accent = theme.HexLedAmber
		bg = theme.HexSurfaceWarningBg
	case "error", "crimson":
		accent = theme.HexLedCrimson
	}
	hdr := lipgloss.NewStyle().Foreground(lipgloss.Color(accent)).Bold(true).Render(defaultDash(title))
	msg := lipgloss.NewStyle().Foreground(theme.Ivory).Render(body)
	return leftAccent(hdr+"\n"+msg, bg, accent, width)
}

func joinWithSpacer(items []string, spacer string) []string {
	if len(items) <= 1 {
		return items
	}
	out := make([]string, 0, len(items)*2-1)
	for i, it := range items {
		if i > 0 {
			out = append(out, spacer)
		}
		out = append(out, it)
	}
	return out
}
