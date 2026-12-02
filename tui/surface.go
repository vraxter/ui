package tui

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/theme"
)

var sgrPattern = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

// bgSeq builds an ANSI 24-bit TrueColor background escape sequence from #RRGGBB.
func bgSeq(hexColor string) string {
	r, g, b := parseHexRGB(hexColor)
	return fmt.Sprintf("\x1b[48;2;%d;%d;%dm", r, g, b)
}

// fgSeq builds an ANSI 24-bit TrueColor foreground escape sequence from #RRGGBB.
func fgSeq(hexColor string) string {
	r, g, b := parseHexRGB(hexColor)
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", r, g, b)
}

func parseHexRGB(hexColor string) (uint8, uint8, uint8) {
	h := strings.TrimPrefix(strings.TrimSpace(hexColor), "#")
	if len(h) != 6 {
		return 8, 9, 12 // TuiBg fallback
	}
	rv, _ := strconv.ParseUint(h[0:2], 16, 8)
	gv, _ := strconv.ParseUint(h[2:4], 16, 8)
	bv, _ := strconv.ParseUint(h[4:6], 16, 8)
	return uint8(rv), uint8(gv), uint8(bv)
}

// rewriteSGRBackground idempotently rewrites SGR resets (\x1b[0m, \x1b[m) and
// default-background codes (49) inside line so TrueColor bgHex never bleeds,
// while strictly preserving reverse-video (\x1b[7m) and explicit background
// sequences (such as the CopperSpecular virtual cursor 48;2;247;212;178).
func rewriteSGRBackground(line, bgHex string) string {
	bg := bgSeq(bgHex)
	rewritten := sgrPattern.ReplaceAllStringFunc(line, func(seq string) string {
		params := strings.TrimSuffix(strings.TrimPrefix(seq, "\x1b["), "m")
		if params == "" || params == "0" {
			return "\x1b[0m" + bg
		}
		parts := strings.Split(params, ";")
		var cleaned []string
		needsBg := false
		for i := 0; i < len(parts); i++ {
			tok := parts[i]
			switch tok {
			case "", "0":
				cleaned = append(cleaned, "0")
				needsBg = true
			case "49":
				needsBg = true
			case "38":
				if i+1 < len(parts) && parts[i+1] == "5" && i+2 < len(parts) {
					cleaned = append(cleaned, parts[i], parts[i+1], parts[i+2])
					i += 2
				} else if i+1 < len(parts) && parts[i+1] == "2" && i+4 < len(parts) {
					cleaned = append(cleaned, parts[i], parts[i+1], parts[i+2], parts[i+3], parts[i+4])
					i += 4
				} else {
					cleaned = append(cleaned, tok)
				}
			case "48":
				// Explicit background set (e.g., virtual cursor or nested pill): preserve it!
				needsBg = false
				if i+1 < len(parts) && parts[i+1] == "5" && i+2 < len(parts) {
					cleaned = append(cleaned, parts[i], parts[i+1], parts[i+2])
					i += 2
				} else if i+1 < len(parts) && parts[i+1] == "2" && i+4 < len(parts) {
					cleaned = append(cleaned, parts[i], parts[i+1], parts[i+2], parts[i+3], parts[i+4])
					i += 4
				} else {
					cleaned = append(cleaned, tok)
				}
			default:
				cleaned = append(cleaned, tok)
			}
		}
		var b strings.Builder
		if needsBg && len(cleaned) > 0 && cleaned[0] == "0" {
			// Re-apply bg right after reset so subsequent tokens (like 7 reverse) keep it.
			b.WriteString("\x1b[0m")
			b.WriteString(bg)
			if len(cleaned) > 1 {
				b.WriteString("\x1b[")
				b.WriteString(strings.Join(cleaned[1:], ";"))
				b.WriteString("m")
			}
			return b.String()
		}
		if len(cleaned) > 0 {
			b.WriteString("\x1b[")
			b.WriteString(strings.Join(cleaned, ";"))
			b.WriteString("m")
		}
		if needsBg {
			b.WriteString(bg)
		}
		return b.String()
	})
	return bg + rewritten
}

// paintSurface paints every line of content onto a continuous edge-to-edge
// TrueColor background (bgHex) padded to exact terminal width with zero bleed.
func paintSurface(content, bgHex string, width int) string {
	if width < 1 {
		width = 1
	}
	lines := strings.Split(content, "\n")
	out := make([]string, len(lines))
	bg := bgSeq(bgHex)
	for i, line := range lines {
		vis := lipgloss.Width(line)
		if vis > width {
			line = lipgloss.NewStyle().MaxWidth(width).Render(line)
			vis = lipgloss.Width(line)
		}
		pad := ""
		if vis < width {
			pad = strings.Repeat(" ", width-vis)
		}
		out[i] = rewriteSGRBackground(line, bgHex) + bg + pad + "\x1b[0m"
	}
	return strings.Join(out, "\n")
}

// solidBox renders a sharp architectural Unicode border box with continuous
// TrueColor bgHex across border edges, padding, and interior content without ANSI bleeding.
func solidBox(content, bgHex, borderHex string, width, padH int) string {
	if width < 6 {
		width = 6
	}
	if padH < 0 {
		padH = 0
	}
	innerWidth := max(width-2-(2*padH), 1)
	bFg := fgSeq(borderHex)
	bg := bgSeq(bgHex)
	hLine := strings.Repeat("─", width-2)

	top := bg + bFg + "┌" + hLine + "┐\x1b[0m"
	bottom := bg + bFg + "└" + hLine + "┘\x1b[0m"

	padStr := strings.Repeat(" ", padH)
	lines := strings.Split(content, "\n")
	rows := make([]string, 0, len(lines)+2)
	rows = append(rows, top)
	for _, line := range lines {
		vis := lipgloss.Width(line)
		if vis > innerWidth {
			line = lipgloss.NewStyle().MaxWidth(innerWidth).Render(line)
			vis = lipgloss.Width(line)
		}
		rightPad := ""
		if vis < innerWidth {
			rightPad = strings.Repeat(" ", innerWidth-vis)
		}
		row := bg + bFg + "│" + bg + padStr +
			rewriteSGRBackground(line, bgHex) + bg + rightPad + padStr +
			bFg + "│\x1b[0m"
		rows = append(rows, row)
	}
	rows = append(rows, bottom)
	return strings.Join(rows, "\n")
}

// leftAccent renders content onto solid bgHex with a full-height architectural
// left accent bar in accentHex, preventing ANSI background gaps on multi-line blocks.
func leftAccent(content, bgHex, accentHex string, width int) string {
	if width < 6 {
		width = 6
	}
	innerWidth := max(width-5, 1)
	aFg := fgSeq(accentHex)
	bg := bgSeq(bgHex)
	lines := strings.Split(content, "\n")
	out := make([]string, len(lines))
	for i, line := range lines {
		vis := lipgloss.Width(line)
		if vis > innerWidth {
			line = lipgloss.NewStyle().MaxWidth(innerWidth).Render(line)
			vis = lipgloss.Width(line)
		}
		pad := ""
		if vis < innerWidth {
			pad = strings.Repeat(" ", innerWidth-vis)
		}
		out[i] = bg + aFg + "┃" + bg + "  " +
			rewriteSGRBackground(line, bgHex) + bg + pad + "  \x1b[0m"
	}
	return strings.Join(out, "\n")
}

// insetSurface centers a block with symmetric horizontal margin painted in canvasBg.
func insetSurface(block, canvasBg string, outerWidth, margin int) string {
	if margin <= 0 {
		return block
	}
	bg := bgSeq(canvasBg)
	pad := bg + strings.Repeat(" ", margin) + "\x1b[0m"
	lines := strings.Split(block, "\n")
	out := make([]string, len(lines))
	for i, ln := range lines {
		vis := lipgloss.Width(ln)
		rem := max(outerWidth-margin-vis, 0)
		rightPad := bg + strings.Repeat(" ", rem) + "\x1b[0m"
		out[i] = pad + ln + rightPad
	}
	return strings.Join(out, "\n")
}

// pill renders a solid TrueColor status capsule with calibrated contrast.
func pill(label, fgHex, bgHex string, bold bool) string {
	st := lipgloss.NewStyle().
		Foreground(lipgloss.Color(fgHex)).
		Background(lipgloss.Color(bgHex)).
		Padding(0, 1)
	if bold {
		st = st.Bold(true)
	}
	return st.Render(label)
}

// quotaBar renders a universal block progress/quota meter using █ (filled) and ░ (empty),
// guaranteed to render cleanly across Windows Terminal (Consolas/Cascadia) and Unix TTYs.
func quotaBar(ratio float64, width int) string {
	if width <= 0 {
		width = 5
	}
	clamped := math.Max(0, math.Min(1, ratio))
	filled := int(math.Round(clamped * float64(width)))
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

// newSigilSpinner constructs the 8-frame Eclipse Singularity kinetic spinner
// progressively illuminated in Copper, CopperLight, and CopperSpecular (100% Consolas-safe).
func newSigilSpinner() spinner.Model {
	spec := lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true)
	light := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true)
	base := lipgloss.NewStyle().Foreground(theme.Copper)

	frames := []string{
		base.Render("─(·)─"),
		base.Render("─(○)─"),
		light.Render("─(●)─"),
		light.Render("═(●)═"),
		spec.Render("═(■)═"),
		light.Render("═(●)═"),
		light.Render("─(●)─"),
		base.Render("─(○)─"),
	}
	return spinner.New(spinner.WithSpinner(spinner.Spinner{
		Frames: frames,
		FPS:    160 * time.Millisecond,
	}))
}

// renderScrollbar draws a Copper (#C87D4B) vertical scrollbar thumb over a
// TitaniumMid (#1C2028) track beside the transcript viewport.
func renderScrollbar(height int, scrollPct float64, totalLines, visibleLines int) string {
	if height <= 0 {
		return ""
	}
	track := lipgloss.NewStyle().Foreground(theme.TitaniumMid).Render("│")
	thumb := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("┃")

	if totalLines <= visibleLines || totalLines == 0 {
		rows := make([]string, height)
		for i := range rows {
			rows[i] = track
		}
		return strings.Join(rows, "\n")
	}
	thumbSize := max(1, int(math.Round(float64(height)*float64(visibleLines)/float64(totalLines))))
	if thumbSize > height {
		thumbSize = height
	}
	maxTop := max(0, height-thumbSize)
	top := int(math.Round(math.Max(0, math.Min(1, scrollPct)) * float64(maxTop)))

	rows := make([]string, height)
	for i := 0; i < height; i++ {
		if i >= top && i < top+thumbSize {
			rows[i] = thumb
		} else {
			rows[i] = track
		}
	}
	return strings.Join(rows, "\n")
}

// joinHorizontalGap joins left and right strings across width with spaces on bgHex.
func joinHorizontalGap(left, right, bgHex string, width int) string {
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	if lw+rw+1 > width && width > rw+2 {
		left = lipgloss.NewStyle().MaxWidth(width - rw - 1).Render(left)
		lw = lipgloss.Width(left)
	}
	gap := width - lw - rw
	if gap < 1 {
		gap = 1
	}
	return paintSurface(left+strings.Repeat(" ", gap)+right, bgHex, width)
}
