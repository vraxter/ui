package tui

import (
	"bytes"
	"fmt"
	"strings"

	"charm.land/glamour/v2"
	"charm.land/glamour/v2/ansi"
	"charm.land/lipgloss/v2"
	"github.com/alecthomas/chroma/v2/formatters"
	"github.com/alecthomas/chroma/v2/lexers"
	xansi "github.com/charmbracelet/x/ansi"

	"github.com/vraxter/ui/theme"
)

type mdSegment struct {
	isCode bool
	lang   string
	body   string
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func uintPtr(u uint) *uint    { return &u }

// vraxterGlamourStyle constructs a strictly calibrated Glamour v2 StyleConfig
// with zero per-line background fills so prose breathes directly on Obsidian.
func vraxterGlamourStyle() ansi.StyleConfig {
	return ansi.StyleConfig{
		Document: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{Color: strPtr(theme.HexIvory)},
			Margin:         uintPtr(0),
		},
		Paragraph: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{Color: strPtr(theme.HexIvory)},
		},
		BlockQuote: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{Color: strPtr(theme.HexStone), Italic: boolPtr(true)},
			Indent:         uintPtr(1),
			IndentToken:    strPtr("│ "),
		},
		List: ansi.StyleList{
			StyleBlock:  ansi.StyleBlock{StylePrimitive: ansi.StylePrimitive{Color: strPtr(theme.HexIvory)}},
			LevelIndent: 2,
		},
		Heading: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Color: strPtr(theme.HexCopperLight),
				Bold:  boolPtr(true),
			},
		},
		H1: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Prefix: "// ",
				Color:  strPtr(theme.HexCopperSpecular),
				Bold:   boolPtr(true),
			},
		},
		H2: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Prefix: "- ",
				Color:  strPtr(theme.HexCopperLight),
				Bold:   boolPtr(true),
			},
		},
		H3: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Color: strPtr(theme.HexCopper),
				Bold:  boolPtr(true),
			},
		},
		Text:           ansi.StylePrimitive{Color: strPtr(theme.HexIvory)},
		Emph:           ansi.StylePrimitive{Color: strPtr(theme.HexStone), Italic: boolPtr(true)},
		Strong:         ansi.StylePrimitive{Color: strPtr(theme.HexIvory), Bold: boolPtr(true)},
		Strikethrough:  ansi.StylePrimitive{Color: strPtr(theme.HexAsh), CrossedOut: boolPtr(true)},
		HorizontalRule: ansi.StylePrimitive{Color: strPtr(theme.HexSlate), Format: "────────────────────────────────────────"},
		Item:           ansi.StylePrimitive{BlockPrefix: "• ", Color: strPtr(theme.HexCopper)},
		Enumeration:    ansi.StylePrimitive{BlockPrefix: ". ", Color: strPtr(theme.HexCopperLight)},
		Link:           ansi.StylePrimitive{Color: strPtr(theme.HexSapphireBright), Underline: boolPtr(true)},
		LinkText:       ansi.StylePrimitive{Color: strPtr(theme.HexSapphireBright), Bold: boolPtr(true)},
		Code: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Prefix: "`",
				Suffix: "`",
				Color:  strPtr(theme.HexCopperLight),
			},
		},
		Table: ansi.StyleTable{
			StyleBlock:      ansi.StyleBlock{StylePrimitive: ansi.StylePrimitive{Color: strPtr(theme.HexIvory)}},
			CenterSeparator: strPtr("┼"),
			ColumnSeparator: strPtr("│"),
			RowSeparator:    strPtr("─"),
		},
	}
}

// splitFencedMarkdown isolates fenced ```lang code blocks from standard prose.
func splitFencedMarkdown(md string) []mdSegment {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var (
		segs    []mdSegment
		buf     []string
		inCode  bool
		curLang string
	)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		segs = append(segs, mdSegment{
			isCode: inCode,
			lang:   curLang,
			body:   strings.Join(buf, "\n"),
		})
		buf = nil
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if !inCode {
				flush()
				inCode = true
				curLang = strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
			} else {
				flush()
				inCode = false
				curLang = ""
			}
			continue
		}
		buf = append(buf, line)
	}
	flush()
	return segs
}

// highlightCode renders code via Chroma v2 using theme.ChromaStyleXML() strictly.
func highlightCode(code, lang string) string {
	lexer := lexers.Get(strings.TrimSpace(lang))
	if lexer == nil {
		lexer = lexers.Analyse(code)
	}
	if lexer == nil {
		lexer = lexers.Fallback
	}
	style, err := theme.RegisterChromaStyle()
	if err != nil || style == nil {
		return lipgloss.NewStyle().Foreground(theme.Ivory).Render(code)
	}
	formatter := formatters.Get("terminal16m")
	if formatter == nil {
		return lipgloss.NewStyle().Foreground(theme.Ivory).Render(code)
	}
	iter, err := lexer.Tokenise(nil, code)
	if err != nil {
		return lipgloss.NewStyle().Foreground(theme.Ivory).Render(code)
	}
	var out bytes.Buffer
	if err := formatter.Format(&out, style, iter); err != nil {
		return lipgloss.NewStyle().Foreground(theme.Ivory).Render(code)
	}
	return strings.TrimRight(out.String(), "\n")
}

// renderCodeCavity renders highlighted code in Sophisticated Kernel's minimal
// deep-obsidian style (top/bottom hairlines, zero line numbers, clickable [COPY] pill).
func renderCodeCavity(code, lang string, maxWidth int) string {
	codeLines := strings.Split(strings.TrimRight(code, "\n"), "\n")
	if len(codeLines) == 0 {
		codeLines = []string{""}
	}
	highlighted := strings.Split(highlightCode(strings.Join(codeLines, "\n"), lang), "\n")
	for len(highlighted) < len(codeLines) {
		highlighted = append(highlighted, "")
	}

	longest := 34
	for _, raw := range codeLines {
		if w := lipgloss.Width(raw); w > longest {
			longest = w
		}
	}
	boxW := min(max(longest+6, 44), min(max(maxWidth, 28), 84))
	innerW := max(boxW-4, 20)

	label := strings.ToLower(strings.TrimSpace(lang))
	if label == "" {
		label = "code"
	}
	countLabel := fmt.Sprintf("%d lines", len(codeLines))
	if len(codeLines) == 1 {
		countLabel = "1 line"
	}

	bg := bgSeq(theme.HexCodeBg)
	rule := bg + fgSeq(theme.HexTitaniumMid) + strings.Repeat("─", boxW) + "\x1b[0m"
	hdrLeft := lipgloss.NewStyle().Foreground(theme.Ash).Render("  " + label)
	copyPill := pill("[COPY]", theme.HexStone, theme.HexTitaniumDark, true)
	hdrRight := lipgloss.NewStyle().Foreground(theme.Ash).Render(countLabel+"  ") + copyPill + "  "
	header := joinHorizontalGap(hdrLeft, hdrRight, theme.HexCodeBg, boxW)

	rows := make([]string, 0, len(codeLines)+3)
	rows = append(rows, rule, header)
	for i := range codeLines {
		hl := highlighted[i]
		if lipgloss.Width(hl) > innerW {
			hl = xansi.Truncate(hl, innerW, "…")
		}
		vis := lipgloss.Width(hl)
		pad := strings.Repeat(" ", max(boxW-2-vis, 0))
		rows = append(rows, bg+"  "+rewriteSGRBackground(hl, theme.HexCodeBg)+bg+pad+"\x1b[0m")
	}
	rows = append(rows, rule)
	return strings.Join(rows, "\n")
}

// renderMarkdown renders Markdown prose via Glamour v2 (zero per-line bg bleed)
// and fenced code blocks via Chroma v2 with clickable [COPY] pills.
func renderMarkdown(md string, width int) string {
	if width < 20 {
		width = 20
	}
	segs := splitFencedMarkdown(md)
	if len(segs) == 0 {
		return ""
	}
	renderer, _ := glamour.NewTermRenderer(
		glamour.WithStyles(vraxterGlamourStyle()),
		glamour.WithWordWrap(width),
	)

	var parts []string
	for _, seg := range segs {
		if seg.isCode {
			parts = append(parts, renderCodeCavity(seg.body, seg.lang, width))
			continue
		}
		trimmed := strings.TrimSpace(seg.body)
		if trimmed == "" {
			continue
		}
		if renderer != nil {
			if rendered, err := renderer.Render(trimmed); err == nil {
				parts = append(parts, strings.Trim(rendered, "\n"))
				continue
			}
		}
		parts = append(parts, lipgloss.NewStyle().Foreground(theme.Ivory).Render(fmt.Sprintf("%s", trimmed)))
	}
	return strings.Join(parts, "\n\n")
}
