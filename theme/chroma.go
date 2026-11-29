package theme

import (
	"fmt"
	"strings"
	"sync"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/styles"
)

// ChromaStyleName is the canonical Chroma v2 registry identifier for Vraxter's
// first-party Obsidian, Titanium & Brushed Copper syntax theme.
const ChromaStyleName = "vraxter-obsidian-copper"

type chromaRule struct {
	tokenType string
	style     string
}

var (
	chromaRegisterOnce sync.Once
	registeredStyle    *chroma.Style
	registeredStyleErr error
)

// ChromaStyleXML returns the official first-party Chroma v2 XML theme definition.
// Every single color maps exclusively to calibrated Vraxter tokens over CodeBg (#050608):
//   - CopperLight (#E2A576): keywords & tags
//   - LedEmerald (#3CE68A): strings & inserted diffs
//   - SapphireBright (#5B8FD9): types, functions, namespaces & attributes
//   - CopperSpecular (#F7D4B2): numbers & constants
//   - Ivory (#F4F1EA): identifiers, text & punctuation
//   - Ash (#868991): comments & line numbers
//   - LedCrimson (#FF5252): syntax errors & deleted diffs
func ChromaStyleXML() string {
	rules := []chromaRule{
		// Base canvas & gutter
		{tokenType: "Background", style: fmt.Sprintf("%s bg:%s", HexIvory, HexCodeBg)},
		{tokenType: "Text", style: HexIvory},
		{tokenType: "LineHighlight", style: fmt.Sprintf("bg:%s", HexTitaniumDark)},
		{tokenType: "LineNumbers", style: HexAsh},
		{tokenType: "LineNumbersTable", style: HexAsh},

		// Comments -> Ash
		{tokenType: "Comment", style: fmt.Sprintf("italic %s", HexAsh)},
		{tokenType: "CommentHashbang", style: fmt.Sprintf("italic %s", HexAsh)},
		{tokenType: "CommentMultiline", style: fmt.Sprintf("italic %s", HexAsh)},
		{tokenType: "CommentSingle", style: fmt.Sprintf("italic %s", HexAsh)},
		{tokenType: "CommentSpecial", style: fmt.Sprintf("italic %s", HexAsh)},
		{tokenType: "CommentPreproc", style: HexCopperLight},
		{tokenType: "CommentPreprocFile", style: HexLedEmerald},

		// Keywords -> CopperLight
		{tokenType: "Keyword", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "KeywordConstant", style: fmt.Sprintf("bold %s", HexCopperSpecular)},
		{tokenType: "KeywordDeclaration", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "KeywordNamespace", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "KeywordPseudo", style: HexCopperLight},
		{tokenType: "KeywordReserved", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "KeywordType", style: HexSapphireBright},
		{tokenType: "OperatorWord", style: fmt.Sprintf("bold %s", HexCopperLight)},

		// Identifiers, Types & Functions -> Ivory / SapphireBright / CopperSpecular
		{tokenType: "Name", style: HexIvory},
		{tokenType: "NameAttribute", style: HexSapphireBright},
		{tokenType: "NameBuiltin", style: HexSapphireBright},
		{tokenType: "NameBuiltinPseudo", style: HexCopperLight},
		{tokenType: "NameClass", style: fmt.Sprintf("bold %s", HexSapphireBright)},
		{tokenType: "NameConstant", style: HexCopperSpecular},
		{tokenType: "NameDecorator", style: HexSapphireBright},
		{tokenType: "NameEntity", style: HexSapphireBright},
		{tokenType: "NameException", style: fmt.Sprintf("bold %s", HexLedCrimson)},
		{tokenType: "NameFunction", style: HexSapphireBright},
		{tokenType: "NameFunctionMagic", style: HexSapphireBright},
		{tokenType: "NameLabel", style: HexSapphireBright},
		{tokenType: "NameNamespace", style: HexSapphireBright},
		{tokenType: "NameOther", style: HexIvory},
		{tokenType: "NameTag", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "NameVariable", style: HexIvory},

		// Strings -> LedEmerald
		{tokenType: "LiteralString", style: HexLedEmerald},
		{tokenType: "LiteralStringAffix", style: HexCopperLight},
		{tokenType: "LiteralStringBacktick", style: HexLedEmerald},
		{tokenType: "LiteralStringChar", style: HexLedEmerald},
		{tokenType: "LiteralStringDoc", style: fmt.Sprintf("italic %s", HexLedEmerald)},
		{tokenType: "LiteralStringDouble", style: HexLedEmerald},
		{tokenType: "LiteralStringEscape", style: HexCopperSpecular},
		{tokenType: "LiteralStringHeredoc", style: HexLedEmerald},
		{tokenType: "LiteralStringInterpol", style: HexCopperSpecular},
		{tokenType: "LiteralStringOther", style: HexLedEmerald},
		{tokenType: "LiteralStringRegex", style: HexLedEmerald},
		{tokenType: "LiteralStringSingle", style: HexLedEmerald},
		{tokenType: "LiteralStringSymbol", style: HexLedEmerald},

		// Numbers & Constants -> CopperSpecular
		{tokenType: "LiteralNumber", style: HexCopperSpecular},
		{tokenType: "LiteralNumberBin", style: HexCopperSpecular},
		{tokenType: "LiteralNumberFloat", style: HexCopperSpecular},
		{tokenType: "LiteralNumberHex", style: HexCopperSpecular},
		{tokenType: "LiteralNumberInteger", style: HexCopperSpecular},
		{tokenType: "LiteralNumberIntegerLong", style: HexCopperSpecular},
		{tokenType: "LiteralNumberOct", style: HexCopperSpecular},
		{tokenType: "LiteralDate", style: HexCopperSpecular},

		// Operators & Punctuation -> Ivory / CopperLight
		{tokenType: "Operator", style: HexCopperLight},
		{tokenType: "Punctuation", style: HexIvory},

		// Generic & Diffs
		{tokenType: "GenericDeleted", style: HexLedCrimson},
		{tokenType: "GenericEmph", style: fmt.Sprintf("italic %s", HexIvory)},
		{tokenType: "GenericError", style: fmt.Sprintf("bold %s", HexLedCrimson)},
		{tokenType: "GenericHeading", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "GenericInserted", style: HexLedEmerald},
		{tokenType: "GenericOutput", style: HexAsh},
		{tokenType: "GenericPrompt", style: fmt.Sprintf("bold %s", HexCopperLight)},
		{tokenType: "GenericStrong", style: fmt.Sprintf("bold %s", HexIvory)},
		{tokenType: "GenericSubheading", style: HexSapphireBright},
		{tokenType: "GenericTraceback", style: HexLedCrimson},
		{tokenType: "Error", style: fmt.Sprintf("bold %s", HexLedCrimson)},
	}

	var b strings.Builder
	fmt.Fprintf(&b, "<style name=%q>\n", ChromaStyleName)
	for _, r := range rules {
		fmt.Fprintf(&b, "  <entry type=%q style=%q/>\n", r.tokenType, r.style)
	}
	b.WriteString("</style>\n")
	return b.String()
}

// ChromaStyle constructs a fresh Chroma v2 *chroma.Style directly from
// ChromaStyleXML(), guaranteeing 100% fidelity between XML export and runtime.
func ChromaStyle() (*chroma.Style, error) {
	style, err := chroma.NewXMLStyle(strings.NewReader(ChromaStyleXML()))
	if err != nil {
		return nil, fmt.Errorf("parse vraxter chroma XML style: %w", err)
	}
	return style, nil
}

// RegisterChromaStyle builds and registers Vraxter's first-party style into
// chroma/v2/styles exactly once and returns the registered *chroma.Style.
func RegisterChromaStyle() (*chroma.Style, error) {
	chromaRegisterOnce.Do(func() {
		s, err := ChromaStyle()
		if err != nil {
			registeredStyleErr = err
			return
		}
		registeredStyle = styles.Register(s)
	})
	return registeredStyle, registeredStyleErr
}
