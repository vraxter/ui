package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/theme"
)

// renderInspector renders the right-side borderless elevated tactical inspector panel,
// toggled via Ctrl+B with pill tabs [1] TOPO, [2] ROOM, and [3] QUOTA.
func (m Model) renderInspector(width, height int) string {
	if width < 24 {
		width = 24
	}
	innerW := max(width-2, 20)

	tabs := m.renderInspectorTabs(innerW)
	var body string
	switch m.inspectorTab {
	case tabTopo:
		body = m.renderTopoTab(innerW)
	case tabRoom:
		body = m.renderRoomTab(innerW)
	default:
		body = m.renderSysQuotaTab(innerW)
	}

	rule := lipgloss.NewStyle().Foreground(theme.TitaniumMid).Render(strings.Repeat("─", innerW))
	contentLines := strings.Split(" "+tabs+"\n "+rule+"\n"+indentBlock(body, " "), "\n")
	targetRows := max(height, 4)
	for len(contentLines) < targetRows {
		contentLines = append(contentLines, "")
	}
	if len(contentLines) > targetRows {
		contentLines = contentLines[:targetRows]
	}
	return paintSurface(strings.Join(contentLines, "\n"), theme.HexTitaniumDark, width)
}

func inspectorTabTitles(innerW int) [3]string {
	sysTitle := "[3] SYS & QUOTA"
	if innerW < 39 {
		sysTitle = "[3] QUOTA"
	}
	return [3]string{"[1] TOPO", "[2] ROOM", sysTitle}
}

// inspectorTabRanges returns exact 0-based inclusive screen X intervals [x0, x1]
// for each of the 3 inspector tab pills inside the borderless elevated panel.
func inspectorTabRanges(inspX, innerW int) [3][2]int {
	titles := inspectorTabTitles(innerW)
	curX := inspX + 1 // 1 col horizontal padding inside elevated surface
	var ranges [3][2]int
	for i, t := range titles {
		w := lipgloss.Width(t) + 2 // pill() adds 1 left + 1 right padding
		ranges[i] = [2]int{curX, curX + w - 1}
		curX += w + 1 // 1 space gap between tab pills
	}
	return ranges
}

func (m Model) renderInspectorTabs(innerW int) string {
	titles := inspectorTabTitles(innerW)
	tabs := [3]inspectorTab{tabTopo, tabRoom, tabSysQuota}
	var out []string
	for i, tab := range tabs {
		if m.inspectorTab == tab {
			out = append(out, pill(titles[i], theme.HexCopperSpecular, theme.HexFocusPillBg, true))
		} else {
			out = append(out, pill(titles[i], theme.HexAsh, theme.HexInactiveBadgeBg, false))
		}
	}
	return strings.Join(out, " ")
}

func (m Model) renderTopoTab(width int) string {
	hdr := lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true).Render("TOPOLOGY STORE & BLAST RADIUS")
	if m.blastErr != nil {
		return strings.Join([]string{
			hdr,
			"",
			lipgloss.NewStyle().Foreground(theme.LedAmber).Render("Blast-radius query unavailable:"),
			lipgloss.NewStyle().Foreground(theme.Ash).Width(width).Render(m.blastErr.Error()),
			"",
			lipgloss.NewStyle().Foreground(theme.Stone).Render("Run /topo <root-node-id> to query."),
		}, "\n")
	}
	if m.blastResult == nil || len(m.blastResult.Nodes) == 0 {
		return strings.Join([]string{
			hdr,
			"",
			lipgloss.NewStyle().Foreground(theme.Ash).Render("No active topology snapshot loaded."),
			lipgloss.NewStyle().Foreground(theme.Stone).Render("Run /topo <node-id> to run BFS impact analysis."),
		}, "\n")
	}

	lines := []string{
		hdr,
		lipgloss.NewStyle().Foreground(theme.Ash).Render(
			fmt.Sprintf("Root: %s · Depth ≤ %d · %d nodes · %d edges",
				m.blastResult.RootNodeID, m.blastResult.MaxDepth, len(m.blastResult.Nodes), len(m.blastResult.Edges)),
		),
		"",
	}
	for _, n := range m.blastResult.Nodes {
		badge := pill("HEALTHY", theme.HexLedEmerald, theme.HexTitaniumDark, true)
		if n.Drifted {
			badge = pill("DRIFTED", theme.HexLedAmber, theme.HexSurfaceWarningBg, true)
		}
		depth := m.blastResult.DepthByNode[n.ID]
		pubTag := ""
		if n.Public {
			pubTag = " " + lipgloss.NewStyle().Foreground(theme.SapphireBright).Render("[PUBLIC]")
		}
		lines = append(lines, fmt.Sprintf("%s %s%s",
			badge,
			lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(n.Name)),
			pubTag,
		))
		lines = append(lines, lipgloss.NewStyle().Foreground(theme.Ash).Render(
			fmt.Sprintf("  id=%s · kind=%s · hop=%d", n.ID, defaultDash(n.Kind), depth),
		))
	}
	if len(m.blastResult.Edges) > 0 {
		lines = append(lines, "", lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("REACHABILITY EDGES"))
		for _, ed := range m.blastResult.Edges {
			lines = append(lines, lipgloss.NewStyle().Foreground(theme.Stone).Render(
				fmt.Sprintf("  %s ─[%s]→ %s", ed.SourceID, ed.Relation, ed.TargetID),
			))
		}
	}
	return strings.Join(lines, "\n")
}

func (m Model) renderRoomTab(width int) string {
	hdr := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("COLLABORATIVE ROOM & RBAC")
	lines := []string{
		hdr,
		lipgloss.NewStyle().Foreground(theme.Ash).Render("Session: " + shortID(m.activeSessionID, "detached")),
		"",
	}

	if m.activeSession != nil {
		lines = append(lines,
			lipgloss.NewStyle().Foreground(theme.Stone).Render("Title: ")+lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(m.activeSession.GetTitle())),
			lipgloss.NewStyle().Foreground(theme.Stone).Render("Owner: ")+lipgloss.NewStyle().Foreground(theme.CopperSpecular).Render(defaultDash(m.activeSession.GetOwnerPrincipal())),
			lipgloss.NewStyle().Foreground(theme.Stone).Render("Status: ")+pill(strings.ToUpper(defaultDash(m.activeSession.GetStatus())), theme.HexLedEmerald, theme.HexTitaniumDark, true),
			"",
			lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("PARTICIPANTS"),
		)
		if len(m.activeSession.GetParticipants()) == 0 {
			lines = append(lines, lipgloss.NewStyle().Foreground(theme.Ash).Render("  (owner only)"))
		}
		for _, p := range m.activeSession.GetParticipants() {
			roleColor := theme.HexSapphireBright
			if strings.EqualFold(p.GetAccessLevel(), "collaborator") || strings.EqualFold(p.GetAccessLevel(), "owner") {
				roleColor = theme.HexCopperLight
			}
			lines = append(lines, fmt.Sprintf("  • %s %s",
				lipgloss.NewStyle().Foreground(theme.Ivory).Render(p.GetPrincipal()),
				pill(p.GetAccessLevel(), roleColor, theme.HexTitaniumDark, true),
			))
		}
	} else {
		lines = append(lines, lipgloss.NewStyle().Foreground(theme.Ash).Width(width).Render("No active session attached. Run /new or /session <id>."))
	}

	lines = append(lines, "", lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("VERTICAL RBAC BINDINGS"))
	if len(m.metrics.RBACBindings) == 0 {
		lines = append(lines, lipgloss.NewStyle().Foreground(theme.Ash).Render("  UDS PeerCred / mTLS X.509 active"))
	} else {
		for _, b := range m.metrics.RBACBindings {
			rc := theme.HexSapphireBright
			if b.Role == "security_admin" || b.Role == "crypto_admin" {
				rc = theme.HexLedEmerald
			} else if b.Role == "policy_admin" || b.Role == "identity_admin" {
				rc = theme.HexCopperLight
			}
			lines = append(lines, fmt.Sprintf("  • %s %s",
				lipgloss.NewStyle().Foreground(theme.Ivory).Render(b.PrincipalID),
				pill(b.Role, rc, theme.HexTitaniumDark, true),
			))
		}
	}

	sigText := "Ed25519 Dual-Sink VERIFIED"
	sigColor := theme.LedEmerald
	if !m.metrics.LedgerValid && m.health != nil {
		sigText = "Ledger Signature Attention Required"
		sigColor = theme.LedCrimson
	}
	lines = append(lines, "", lipgloss.NewStyle().Foreground(sigColor).Bold(true).Render("● "+sigText))
	return strings.Join(lines, "\n")
}

func (m Model) renderSysQuotaTab(_ int) string {
	hdr := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("SYSTEM, LICENSE & QUOTAS")

	circuit := defaultDash(m.metrics.CircuitState)
	circuitColor := theme.HexLedEmerald
	if strings.EqualFold(circuit, "half_open") {
		circuitColor = theme.HexLedAmber
	} else if strings.EqualFold(circuit, "open") {
		circuitColor = theme.HexLedCrimson
	} else if strings.EqualFold(circuit, "disabled") {
		circuitColor = theme.HexSapphireBright
	}

	maxTok := m.metrics.TokensMax
	if maxTok <= 0 {
		maxTok = 32000
	}
	tokBar := lipgloss.NewStyle().Foreground(theme.Copper).Render(quotaBar(m.tokenRatioPos, 10))
	fastRatio := float64(m.metrics.FastQueueDepth) / float64(max(m.metrics.FastQueueCap, 1))
	slowRatio := float64(m.metrics.SlowQueueDepth) / float64(max(m.metrics.SlowQueueCap, 1))

	lbl := lipgloss.NewStyle().Foreground(theme.Ash)
	val := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true)

	lines := []string{
		hdr,
		"",
		lbl.Render("License:     ") + pill(defaultDash(m.metrics.LicenseStatus), theme.HexLedEmerald, theme.HexTitaniumDark, true),
		lbl.Render("Circuit:     ") + pill(strings.ToUpper(circuit), circuitColor, theme.HexTitaniumDark, true),
		lbl.Render("Ledger Tip:  ") + val.Render(fmt.Sprintf("#%d", m.metrics.LedgerSeq)),
		lbl.Render("Dual Sink:   ") + val.Render(boolStatus(m.metrics.DualSinkConsistent)),
		"",
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("TOKEN WINDOW BUDGET"),
		fmt.Sprintf("%s  %s", tokBar, val.Render(fmt.Sprintf("%d / %d", m.metrics.TokensUsed, maxTok))),
		"",
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("OODA QUEUE TELEMETRY"),
		fmt.Sprintf("%s %s %s",
			lbl.Render("Fast:"),
			lipgloss.NewStyle().Foreground(theme.SapphireBright).Render(quotaBar(fastRatio, 8)),
			val.Render(fmt.Sprintf("%d/%d", m.metrics.FastQueueDepth, m.metrics.FastQueueCap)),
		),
		fmt.Sprintf("%s %s %s",
			lbl.Render("Slow:"),
			lipgloss.NewStyle().Foreground(theme.Copper).Render(quotaBar(slowRatio, 8)),
			val.Render(fmt.Sprintf("%d/%d", m.metrics.SlowQueueDepth, m.metrics.SlowQueueCap)),
		),
		"",
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("WASM SANDBOX METRICS"),
		lbl.Render("Peak Linear Mem: ") + val.Render(formatBytes(m.metrics.PeakWasmMemBytes)),
		lbl.Render("Last Fuel Used:  ") + val.Render(fmt.Sprintf("%d instr", m.metrics.LastFuelConsumed)),
		lbl.Render("Pending HITL:    ") + val.Render(fmt.Sprintf("%d tickets", len(m.pendingApprovals))),
		"",
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("OBJECTIVES & GOVERNANCE"),
		lbl.Render("Objectives:      ") + val.Render(fmt.Sprintf("%d tracked", m.metrics.ObjectivesCount)),
		lbl.Render("Capabilities:    ") + val.Render(fmt.Sprintf("%d verified", m.metrics.CapabilitiesCount)),
		lbl.Render("Config Version:  ") + val.Render(fmt.Sprintf("v%d (%s)", max(m.metrics.ConfigVersion, 1), defaultDash(m.metrics.ConfigValidation))),
		lbl.Render("Revocations:     ") + val.Render(fmt.Sprintf("%d active", m.metrics.RevocationsCount)),
		"",
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("ACTIVE SESSIONS"),
		lbl.Render("Attached: ") + val.Render(shortID(m.activeSessionID, "detached")) + lbl.Render(fmt.Sprintf(" (%d total)", len(m.sessions))),
	}
	sigText := "Ed25519 Dual-Sink VERIFIED"
	sigColor := theme.LedEmerald
	if !m.metrics.LedgerValid && m.health != nil {
		sigText = "Ledger Signature Attention"
		sigColor = theme.LedCrimson
	}
	lines = append(lines, "", lipgloss.NewStyle().Foreground(sigColor).Bold(true).Render(brandMicroMark+" "+sigText))
	return strings.Join(lines, "\n")
}

func indentBlock(content, prefix string) string {
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}

func boolStatus(ok bool) string {
	if ok {
		return "CONSISTENT"
	}
	return "UNVERIFIED"
}

func formatBytes(b uint64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
