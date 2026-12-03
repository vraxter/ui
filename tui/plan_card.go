package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/theme"
)

const maxPlanParamLines = 10

// renderStrategyCard renders Sophisticated Kernel's WYSIWYS PlanGate card:
// shows plan summary, every step's kind/target/rationale, the exact JCS-hashed
// parameters_json, any requested vault secret_refs, and the canonical SHA-256.
func renderStrategyCard(plan *vraxterv1.ExecutionPlan, width int) string {
	if plan == nil {
		return ""
	}
	panelBg := theme.HexSpecialistBlockBg // #130F0F muted copper-obsidian
	innerW := max(width-4, 36)

	title := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render(brandMicroMark+" ") +
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("EXECUTION PLAN") +
		lipgloss.NewStyle().Foreground(theme.Ash).Render(" · PLANGATE")

	stLabel, stColor := formatPlanStatus(plan.GetStatus())
	statusText := lipgloss.NewStyle().Foreground(lipgloss.Color(stColor)).Bold(true).Render(stLabel)
	header := joinHorizontalGap(title, statusText, panelBg, innerW)

	rows := []string{header}
	if sum := strings.TrimSpace(plan.GetSummary()); sum != "" && !strings.HasSuffix(sum, "planned step(s)") {
		wrapped := lipgloss.NewStyle().Foreground(theme.Stone).Width(max(innerW-2, 24)).Render(sum)
		for _, wl := range strings.Split(wrapped, "\n") {
			rows = append(rows, "  "+wl)
		}
	}

	steps := plan.GetSteps()
	if len(steps) == 0 {
		rows = append(rows, "  "+lipgloss.NewStyle().Foreground(theme.Ash).Render("No actions queued"))
	} else {
		for i, st := range steps {
			rows = append(rows, renderPlannedStepRows(i, st, innerW)...)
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

func formatPlanStatus(raw string) (label, hexColor string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "executed", "completed":
		return strings.ToUpper(strings.TrimSpace(raw)), theme.HexLedEmerald
	case "approved", "executing":
		return "EXECUTING", theme.HexLedAmber
	case "rejected":
		return "REJECTED", theme.HexLedCrimson
	case "failed", "error":
		return "FAILED", theme.HexLedCrimson
	case "pending_confirmation", "pending", "":
		return "AWAITING CONFIRMATION", theme.HexCopperLight
	default:
		return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), "_", " ")), theme.HexCopperLight
	}
}

func renderPlannedStepRows(idx int, st *vraxterv1.PlannedStep, innerW int) []string {
	spec := strings.TrimSpace(st.GetSpecialistId())
	if spec == "" {
		spec = "supervisor"
	}
	badge := pill(fmt.Sprintf("%02d @%s", idx+1, strings.ToUpper(spec)), theme.HexCopperLight, theme.HexVraxterBlockBg, true)
	kindTag := ""
	if k := strings.TrimSpace(st.GetKind()); k != "" {
		kindTag = lipgloss.NewStyle().Foreground(theme.Ash).Render(k+" · ")
	}
	tgt := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(defaultDash(st.GetTarget()))
	hitlTag := ""
	if st.GetRequiresHitl() {
		hitlTag = "  " + lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).Render("[HITL]")
	}
	rows := []string{"  " + badge + "  " + kindTag + tgt + hitlTag}

	detailW := max(innerW-8, 22)
	if rat := strings.TrimSpace(st.GetRationale()); rat != "" {
		wrapped := lipgloss.NewStyle().Foreground(theme.Stone).Width(detailW).Render(rat)
		for _, wl := range strings.Split(wrapped, "\n") {
			rows = append(rows, "      "+wl)
		}
	}

	if paramLines := formatPlanParams(st.GetParametersJson(), detailW); len(paramLines) > 0 {
		lbl := lipgloss.NewStyle().Foreground(theme.Ash).Render("params: ")
		valSt := lipgloss.NewStyle().Foreground(theme.CopperSpecular)
		if len(paramLines) == 1 && lipgloss.Width(paramLines[0])+8 <= detailW {
			rows = append(rows, "      "+lbl+valSt.Render(paramLines[0]))
		} else {
			rows = append(rows, "      "+lbl)
			for _, pl := range paramLines {
				rows = append(rows, "        "+valSt.Render(pl))
			}
		}
	}

	secLbl := lipgloss.NewStyle().Foreground(theme.Ash).Render("secrets: ")
	if refs := st.GetSecretRefs(); len(refs) > 0 {
		secVal := lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).Render("[" + strings.Join(refs, ", ") + "]")
		rows = append(rows, "      "+secLbl+secVal)
	} else {
		rows = append(rows, "      "+secLbl+lipgloss.NewStyle().Foreground(theme.Ash).Render("none"))
	}
	return rows
}

func formatPlanParams(raw []byte, maxWidth int) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err == nil {
		if compact.Len() <= max(maxWidth-8, 24) {
			return []string{compact.String()}
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, compact.Bytes(), "", "  "); err == nil {
			lines := strings.Split(pretty.String(), "\n")
			if len(lines) > maxPlanParamLines {
				omitted := len(lines) - maxPlanParamLines
				lines = append(lines[:maxPlanParamLines], fmt.Sprintf("... (+%d more lines)", omitted))
			}
			for i, l := range lines {
				if lipgloss.Width(l) > maxWidth {
					lines[i] = lipgloss.NewStyle().MaxWidth(maxWidth).Render(l)
				}
			}
			return lines
		}
	}
	s := string(trimmed)
	if lipgloss.Width(s) > maxWidth {
		s = lipgloss.NewStyle().MaxWidth(maxWidth).Render(s)
	}
	return []string{s}
}
