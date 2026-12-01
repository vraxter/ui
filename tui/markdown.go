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
// with zero per-line background fills so outer surfaces remain continuous.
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
			IndentToken:    strPtr("▎ "),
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
				Prefix: "▸ ",
				Color:  strPtr(theme.HexCopperSpecular),
				Bold:   boolPtr(true),
			},
		},
		H2: ansi.StyleBlock{
			StylePrimitive: ansi.StylePrimitive{
				Prefix: "▪ ",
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
				Color:  strPtr(theme.HexSapphireBright),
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

// splitFencedMarkdown isolates fenced ```lang code blocks from standard prose
// so code blocks render inside #050608 cavities with our first-party Chroma style.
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

// renderCodeCavity renders highlighted code inside a CodeBg (#050608) cavity
// topped by a CodeHeaderBg (#0B0D10) language strip.
func renderCodeCavity(code, lang string, width int) string {
	if width < 16 {
		width = 16
	}
	label := strings.ToUpper(strings.TrimSpace(lang))
	if label == "" {
		label = "CODE"
	}
	hdrLeft := lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true).Render("  " + label)
	hdrRight := lipgloss.NewStyle().Foreground(theme.Ash).Render("CHROMA // VRAXTER  ")
	header := joinHorizontalGap(hdrLeft, hdrRight, theme.HexCodeHeaderBg, width)

	highlighted := highlightCode(code, lang)
	var indented []string
	for _, l := range strings.Split(highlighted, "\n") {
		indented = append(indented, "  "+l)
	}
	body := paintSurface(strings.Join(indented, "\n"), theme.HexCodeBg, width)
	return header + "\n" + body
}

// renderMarkdown renders Markdown prose via Glamour v2 (zero per-line bg bleed)
// and fenced code blocks via Chroma v2 over CodeBg (#050608).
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
	return strings.Join(parts, "\n")
}
