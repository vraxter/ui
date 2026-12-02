package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/theme"
)

// renderFeedEntry dispatches any timeline entry onto the Sophisticated Kernel canvas.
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

// renderUserBlock renders a compact minimal Copper-accented prompt bar with right timestamp.
func renderUserBlock(e feedEntry, width int) string {
	innerW := max(width-5, 24)
	ts := e.Timestamp.Local().Format("15:04:05")
	stamp := lipgloss.NewStyle().Foreground(theme.Ash).Render("YOU // " + ts)
	prefix := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("> ")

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
	return leftAccent(strings.Join(outLines, "\n"), theme.HexUserBlockBg, theme.HexCopper, width)
}

func highlightInlineTokens(line string) string {
	words := strings.Split(line, " ")
	ivory := lipgloss.NewStyle().Foreground(theme.Ivory)
	tok := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true)
	for i, w := range words {
		if (strings.HasPrefix(w, "/") || strings.HasPrefix(w, "@")) && len(w) > 1 {
			words[i] = tok.Render(w)
		} else {
			words[i] = ivory.Render(w)
		}
	}
	return strings.Join(words, " ")
}

// renderAssistantBlock renders Supervisor/Specialist replies in Sophisticated Kernel's
// "guide" style: thin vertical CopperLine guide directly on Obsidian, Eclipse micro-mark,
// bounded 108ch reading width, and quiet inline forensic provenance.
func renderAssistantBlock(e feedEntry, width int, specialist bool) string {
	mark := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render(brandMicroMark + " ")
	badgeText := "VRAXTER"
	badgeColor := theme.CopperLight
	if specialist {
		badgeText = "@" + strings.ToUpper(defaultDash(e.Author))
		badgeColor = theme.CopperSpecular
	}

	innerW := max(width-5, 24)
	hdrLeft := mark + lipgloss.NewStyle().Foreground(badgeColor).Bold(true).Render(badgeText)
	hdrRight := lipgloss.NewStyle().Foreground(theme.Ash).Render(e.Timestamp.Local().Format("15:04:05"))
	hdr := joinHorizontalGap(hdrLeft, hdrRight, theme.HexTuiBg, innerW)

	readW := min(innerW, 108)
	body := renderMarkdown(e.Body, readW)

	parts := []string{hdr}
	if body != "" {
		parts = append(parts, body)
	}
	if e.Receipt != nil {
		receipt := fmt.Sprintf("· %d tok · %dms · %d skills · Ledger #%d · Ed25519",
			e.Receipt.Tokens, e.Receipt.LatencyMS, e.Receipt.Skills, e.Receipt.LedgerSeq)
		parts = append(parts, lipgloss.NewStyle().Foreground(theme.Ash).Render(receipt))
	}
	return thinLeftGuide(strings.Join(parts, "\n"), theme.HexTuiBg, theme.HexCopperLine, width)
}

// thinLeftGuide renders a subtle hairline left guide ('│') directly on canvasBg.
func thinLeftGuide(content, bgHex, guideHex string, width int) string {
	if width < 6 {
		width = 6
	}
	innerWidth := max(width-4, 1)
	gFg := fgSeq(guideHex)
	bg := bgSeq(bgHex)
	lines := strings.Split(content, "\n")
	out := make([]string, len(lines))
	for i, line := range lines {
		vis := lipgloss.Width(line)
		if vis > innerWidth {
			line = lipgloss.NewStyle().MaxWidth(innerWidth).Render(line)
			vis = lipgloss.Width(line)
		}
		pad := strings.Repeat(" ", max(innerWidth-vis, 0))
		out[i] = bg + gFg + "│" + bg + "  " + rewriteSGRBackground(line, bgHex) + bg + pad + " \x1b[0m"
	}
	return strings.Join(out, "\n")
}

// renderStrategyCard renders Sophisticated Kernel's compact inline "stepper"
// Execution Plan framed only by subtle top and bottom CopperLine hairlines.
func renderStrategyCard(plan *vraxterv1.ExecutionPlan, width int) string {
	if plan == nil {
		return ""
	}
	panelBg := theme.HexSpecialistBlockBg // #130F0F muted copper-obsidian
	innerW := max(width-4, 36)

	title := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render(brandMicroMark+" ") +
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("EXECUTION PLAN") +
		lipgloss.NewStyle().Foreground(theme.Ash).Render(" · PLANGATE")

	rawStatus := strings.ToLower(strings.TrimSpace(plan.GetStatus()))
	stLabel := "AWAITING CONFIRMATION"
	stColor := theme.HexCopperLight
	switch rawStatus {
	case "approved", "executed", "completed":
		stLabel = strings.ToUpper(rawStatus)
		stColor = theme.HexLedEmerald
	case "rejected":
		stLabel = "REJECTED"
		stColor = theme.HexLedCrimson
	case "pending_confirmation", "pending", "":
		stLabel = "AWAITING CONFIRMATION"
		stColor = theme.HexCopperLight
	default:
		stLabel = strings.ToUpper(strings.ReplaceAll(rawStatus, "_", " "))
	}
	statusText := lipgloss.NewStyle().Foreground(lipgloss.Color(stColor)).Bold(true).Render(stLabel)
	header := joinHorizontalGap(title, statusText, panelBg, innerW)

	rows := []string{header}
	steps := plan.GetSteps()
	if len(steps) == 0 {
		rows = append(rows, "  "+lipgloss.NewStyle().Foreground(theme.Ash).Render("No actions queued"))
	} else {
		for i, st := range steps {
			spec := strings.TrimSpace(st.GetSpecialistId())
			if spec == "" {
				spec = "supervisor"
			}
			badge := pill(fmt.Sprintf("%02d @%s", i+1, strings.ToUpper(spec)), theme.HexCopperLight, theme.HexVraxterBlockBg, true)
			tgt := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(st.GetTarget()))
			ratText := defaultDash(st.GetRationale())
			hitlTag := ""
			if st.GetRequiresHitl() {
				hitlTag = "  " + lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).Render("[HITL]")
			}
			prefix := "  " + badge + "  " + tgt
			single := prefix + lipgloss.NewStyle().Foreground(theme.Stone).Render(" — "+ratText) + hitlTag
			if lipgloss.Width(single) <= innerW {
				rows = append(rows, single)
			} else {
				rows = append(rows, prefix+hitlTag)
				wrapped := lipgloss.NewStyle().Foreground(theme.Stone).Width(max(innerW-6, 20)).Render(ratText)
				for _, wl := range strings.Split(wrapped, "\n") {
					rows = append(rows, "      "+wl)
				}
			}
		}
	}
	footer := "  " + lipgloss.NewStyle().Foreground(theme.Ash).Render(
		fmt.Sprintf("ID %s · JCS SHA-256 %s", shortID(plan.GetPlanId(), "-"), shortID(plan.GetPlanHash(), "-")),
	)
	rows = append(rows, footer)

	rule := bgSeq(panelBg) + fgSeq(theme.HexCopperLine) + strings.Repeat("─", width) + "\x1b[0m"
	bodyLines := make([]string, len(rows))
	for i, r := range rows {
		bodyLines[i] = paintSurface("  "+r, panelBg, width)
	}
	return rule + "\n" + strings.Join(bodyLines, "\n") + "\n" + rule
}

// renderPreFlightCard renders an ultra-subtle muted WASM pre-flight trace line.
func renderPreFlightCard(pf *preFlightData, width int) string {
	if pf == nil {
		return ""
	}
	sig := "Ed25519 VERIFIED"
	if !pf.SigVerified {
		sig = "Ed25519 UNVERIFIED"
	}
	fuel := "Wazero Fuel & QuotaFS OK"
	if !pf.FuelOK {
		fuel = "Quota Review"
	}
	mark := lipgloss.NewStyle().Foreground(theme.SapphireBright).Render(brandMicroMark)
	text := fmt.Sprintf("WASM PRE-FLIGHT · %s — %s · %s (sha256:%s)", defaultDash(pf.SkillName), sig, fuel, shortID(pf.Digest, "verified"))
	if lipgloss.Width(text)+6 <= width {
		return paintSurface("  "+mark+" "+lipgloss.NewStyle().Foreground(theme.Ash).Render(text), theme.HexTuiBg, width)
	}
	wrapped := strings.Split(lipgloss.NewStyle().Foreground(theme.Ash).Width(max(width-8, 20)).Render(text), "\n")
	out := []string{"  " + mark + " " + wrapped[0]}
	for _, wl := range wrapped[1:] {
		out = append(out, "      "+wl)
	}
	return paintSurface(strings.Join(out, "\n"), theme.HexTuiBg, width)
}

// renderHITLCard renders the elevated Enterprise Policy Manual Approval Gate
// with Eclipse micro-mark and tone-on-tone warm umber surface (#14110E).
func renderHITLCard(h *pendingHITL, width int) string {
	if h == nil {
		return ""
	}
	innerW := max(width-5, 42)
	hdrLeft := lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).
		Render(brandMicroMark + " ENTERPRISE POLICY: MANUAL EXECUTION APPROVAL REQUIRED")
	hdrRight := lipgloss.NewStyle().Foreground(theme.Ash).Render("HITL GATE")
	hdr := joinHorizontalGap(hdrLeft, hdrRight, theme.HexApprovalCardBg, innerW)

	colW := min(max((innerW-6)/3, 16), 38)
	c1 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("SKILL / PLAN ID"),
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render(shortID(h.Identifier, "-")),
		lipgloss.NewStyle().Foreground(theme.Stone).Render("by " + defaultDash(h.RequestedBy)),
	}, "\n"))
	c2 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("WAZERO CAPABILITY SCOPE"),
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(h.Capability)),
		lipgloss.NewStyle().Foreground(theme.Stone).Render(defaultDash(h.Rationale)),
	}, "\n"))
	c3 := lipgloss.NewStyle().Width(colW).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Ash).Render("ACTION HASH / TARGET"),
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render(defaultDash(h.Target)),
		lipgloss.NewStyle().Foreground(theme.Ash).Render(shortID(h.ActionHash, "jcs-sha256")),
	}, "\n"))

	cols := lipgloss.JoinHorizontal(lipgloss.Top, c1, "   ", c2, "   ", c3)
	return leftAccent(hdr+"\n\n"+cols, theme.HexApprovalCardBg, theme.HexLedAmber, width)
}

func renderHelpCard(width int) string {
	title := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).
		Render(brandMicroMark + " VRAXTER WORKSTATION // COMMAND & SHORTCUT REFERENCE")
	cmdSt := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Width(20)
	descSt := lipgloss.NewStyle().Foreground(theme.Ash)
	rows := []string{
		title,
		"",
		cmdSt.Render("/help, /?") + descSt.Render("Show this command & keybinding reference"),
		cmdSt.Render("/plan <task>") + descSt.Render("Generate signed Execution Plan (PlanGate)"),
		cmdSt.Render("/approve, /accept") + descSt.Render("Approve active HITL ticket or pending ExecutionPlan"),
		cmdSt.Render("/reject, /deny") + descSt.Render("Reject active HITL ticket or pending ExecutionPlan"),
		cmdSt.Render("/audit [query]") + descSt.Render("Verify Ed25519 ledger chain or query forensic log"),
		cmdSt.Render("/topo [rootNode]") + descSt.Render("Focus [1] TOPO inspector & query Blast Radius"),
		cmdSt.Render("/skills") + descSt.Render("List loaded WASM skills in active scope"),
		cmdSt.Render("/playbooks [q]") + descSt.Render("Search offline FTS5 verified runbooks"),
		cmdSt.Render("/promote [title]") + descSt.Render("Close & promote active session to a Playbook"),
		cmdSt.Render("/artifacts") + descSt.Render("List SHA-256 artifacts emitted in this session"),
		cmdSt.Render("/session [id]") + descSt.Render("Load an existing collaborative session by ID"),
		cmdSt.Render("/new [title]") + descSt.Render("Create a fresh encrypted session via SessionService"),
		cmdSt.Render("/copy [code]") + descSt.Render("Copy latest response (or click [COPY] on code blocks)"),
		cmdSt.Render("/clear") + descSt.Render("Clear local transcript feed"),
		cmdSt.Render("/quit, /exit") + descSt.Render("Disconnect cleanly and exit workstation"),
		"",
		lipgloss.NewStyle().Foreground(theme.Stone).Render("Mouse: Click [COPY] on code · Drag to copy text · Click Inspector tabs"),
		lipgloss.NewStyle().Foreground(theme.Stone).Render("Input: Ctrl+A Select · Shift+Arrows · Ctrl+C/X/V · Ctrl+B Panel · Ctrl+H Hero"),
	}
	return leftAccent(strings.Join(rows, "\n"), theme.HexVraxterBlockBg, theme.HexCopperLine, width)
}

// renderNoticeCard renders an ultra-subtle muted inline status line with Eclipse micro-mark.
func renderNoticeCard(title, body, severity string, width int) string {
	dotColor := theme.Copper
	switch strings.ToLower(severity) {
	case "ok", "verified", "emerald":
		dotColor = theme.LedEmerald
	case "warn", "amber":
		dotColor = theme.LedAmber
	case "error", "crimson":
		dotColor = theme.LedCrimson
	}
	mark := lipgloss.NewStyle().Foreground(dotColor).Render(brandMicroMark + " ")
	msgLines := strings.Split(strings.TrimSpace(body), "\n")
	if len(msgLines) <= 1 {
		full := defaultDash(title) + " — " + strings.TrimSpace(body)
		if lipgloss.Width(full)+6 <= width {
			return paintSurface("  "+mark+lipgloss.NewStyle().Foreground(theme.Ash).Render(full), theme.HexTuiBg, width)
		}
		wrapped := strings.Split(lipgloss.NewStyle().Foreground(theme.Ash).Width(max(width-8, 20)).Render(full), "\n")
		out := []string{"  " + mark + wrapped[0]}
		for _, wl := range wrapped[1:] {
			out = append(out, "      "+wl)
		}
		return paintSurface(strings.Join(out, "\n"), theme.HexTuiBg, width)
	}
	out := []string{"  " + mark + lipgloss.NewStyle().Foreground(theme.Ash).Render(defaultDash(title))}
	for _, ml := range msgLines {
		out = append(out, "      "+lipgloss.NewStyle().Foreground(theme.Ash).Render(ml))
	}
	return paintSurface(strings.Join(out, "\n"), theme.HexTuiBg, width)
}
