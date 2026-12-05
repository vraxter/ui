package tui

import (
	"context"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/harmonica"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

const (
	minComposerLines = 1
	maxComposerLines = 5
	compactHeroH     = 28
	animFrameStep    = 33 * time.Millisecond
)

// Model is the root Bubble Tea v2 workstation model backed exclusively by rpc.Client.
type Model struct {
	ctx             context.Context
	client          *rpc.Client
	scope           rpc.Scope
	operatorName    string
	refreshInterval time.Duration

	width  int
	height int

	heroVisible    bool
	heroUserPinned bool
	inspectorOpen  bool
	inspectorTab   inspectorTab
	focus          focusZone

	composer textarea.Model
	viewport viewport.Model
	spinner  spinner.Model

	scrollSpring  harmonica.Spring
	scrollPos     float64
	scrollVel     float64
	scrollTarget  float64
	tokenSpring   harmonica.Spring
	tokenRatioPos float64
	tokenRatioVel float64
	tokenRatioTgt float64

	health           *vraxterv1.HealthStatus
	configResp       *vraxterv1.GetConfigResponse
	sessions         []*vraxterv1.Session
	activeSessionID  string
	activeSession    *vraxterv1.Session
	pendingApprovals []*vraxterv1.ApprovalTicket
	activeHITL       *pendingHITL
	decisionIdx      decisionChoice
	amending         bool
	amendInput       string

	blastResult *rpc.BlastRadiusResult
	blastErr    error
	artifacts   []*vraxterv1.ArtifactOutput
	metrics     telemetryMetrics
	entries     []feedEntry

	acItems []autocompleteItem
	acIndex int

	sel             textSelection
	inputSel        inputSelection
	vpPlainLines    []string
	codeCopyTargets []codeCopyTarget
	nativeSelect    bool
	copyToast       string
	copyToastUntil  time.Time

	streaming       bool
	streamID        int
	streamStage     string
	streamStartedAt time.Time
	lastErr         error
	updatedAt       time.Time
	quitting        bool
}

// NewModel builds the full Charmbracelet v2 operator workstation model.
func NewModel(ctx context.Context, client *rpc.Client, opts Options) Model {
	if ctx == nil {
		ctx = context.Background()
	}
	interval := opts.RefreshInterval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}
	scope := opts.Scope
	if client != nil && scope.TenantID == "" {
		scope = client.Scope()
	}
	operator := strings.TrimSpace(opts.OperatorName)
	if operator == "" {
		operator = detectOperatorName()
	}

	ta := buildComposer()
	vp := viewport.New(viewport.WithWidth(84), viewport.WithHeight(12))
	vp.MouseWheelEnabled = false // handled smoothly via harmonica spring

	m := Model{
		ctx:             ctx,
		client:          client,
		scope:           scope,
		operatorName:    operator,
		refreshInterval: interval,
		width:           110,
		height:          34,
		heroVisible:     true,
		inspectorTab:    tabSysQuota,
		focus:           focusComposer,
		composer:        ta,
		viewport:        vp,
		spinner:         newSigilSpinner(),
		scrollSpring:    harmonica.NewSpring(harmonica.FPS(30), 9.0, 0.95),
		tokenSpring:     harmonica.NewSpring(harmonica.FPS(30), 6.0, 0.9),
		metrics: telemetryMetrics{
			Mode:          "fast",
			TokensMax:     32000,
			FastQueueCap:  256,
			SlowQueueCap:  64,
			CircuitState:  "disabled",
			LicenseStatus: "OFFLINE LICENSE OK",
			IsolationMode: "AIRGAP: STRICT",
		},
	}
	m.syncLayout()
	return m
}

func buildComposer() textarea.Model {
	ta := textarea.New()
	ta.Placeholder = "Ask Vraxter, /run <skill>, /objectives, /config-history, /revocations, /audit..."
	ta.ShowLineNumbers = false
	ta.EndOfBufferCharacter = ' '
	ta.DynamicHeight = true
	ta.MinHeight = minComposerLines
	ta.MaxHeight = maxComposerLines
	ta.SetHeight(minComposerLines)
	ta.SetWidth(76)
	ta.SetVirtualCursor(false)
	ta.SetPromptFunc(2, func(info textarea.PromptInfo) string {
		if info.LineNumber == 0 {
			return "> "
		}
		return "  "
	})

	styles := textarea.DefaultDarkStyles()
	styles.Focused.Base = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.Ivory)
	styles.Focused.Text = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.Ivory)
	styles.Focused.CursorLine = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.Ivory)
	styles.Focused.Placeholder = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.Ash)
	styles.Focused.Prompt = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.CopperSpecular).Bold(true)
	styles.Focused.EndOfBuffer = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.InputBg)
	styles.Blurred = styles.Focused
	styles.Blurred.Prompt = lipgloss.NewStyle().Background(theme.InputBg).Foreground(theme.Copper)
	styles.Cursor.Color = theme.Copper
	styles.Cursor.Shape = tea.CursorBar
	styles.Cursor.Blink = true
	ta.SetStyles(styles)
	_ = ta.Focus()
	return ta
}

// Init triggers initial gRPC snapshots, telemetry, and animation timers.
func (m Model) Init() tea.Cmd {
	return tea.Batch(
		fetchSnapshotCmd(m.ctx, m.client),
		startTelemetryCmd(m.ctx, m.client),
		m.refreshTickCmd(),
		animTickCmd(),
	)
}

// Update processes keyboard, mouse, resize, spring animations, and gRPC events.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = max(msg.Width, 48)
		m.height = max(msg.Height, 16)
		m.sel = textSelection{}
		m.inputSel = inputSelection{}
		if !m.heroUserPinned {
			m.heroVisible = m.height >= compactHeroH
		}
		m.syncLayout()
		m.rebuildViewport(false)
		return m, tea.ClearScreen

	case tea.KeyPressMsg:
		return m.handleKey(msg)

	case tea.MouseWheelMsg:
		return m.handleMouseWheel(msg)

	case tea.MouseClickMsg:
		return m.handleMouseClick(msg)

	case tea.MouseMotionMsg:
		return m.handleMouseMotion(msg)

	case tea.MouseReleaseMsg:
		return m.handleMouseRelease(msg)

	case clipboardCopiedMsg:
		m.handleClipboardCopied(msg)
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		if m.streaming {
			return m, cmd
		}
		return m, nil

	case refreshTickMsg:
		return m, tea.Batch(fetchSnapshotCmd(m.ctx, m.client), m.refreshTickCmd())

	case animTickMsg:
		m.stepSprings()
		return m, animTickCmd()

	case snapshotMsg:
		m.handleSnapshot(msg)
		return m, nil

	case telemetryStreamReadyMsg:
		return m, waitTelemetryCmd(msg.ch)

	case telemetryEventMsg:
		applyTelemetryDetails(msg.event, &m.metrics)
		m.updateTokenTarget()
		return m, waitTelemetryCmd(msg.ch)

	case telemetryEndedMsg:
		return m, nil

	case converseStreamStartedMsg:
		return m, waitConversePacketCmd(msg.streamID, msg.ch, m.streamStartedAt)

	case converseProgressMsg:
		cmd := m.handleConverseProgress(msg)
		return m, cmd

	case converseDoneMsg:
		m.handleConverseDone(msg)
		return m, fetchSnapshotCmd(m.ctx, m.client)

	case approvalResolvedMsg:
		m.handleApprovalResolved(msg)
		return m, fetchSnapshotCmd(m.ctx, m.client)

	case auditVerifiedMsg:
		m.handleAuditVerified(msg)
		return m, nil

	case blastRadiusMsg:
		m.handleBlastRadius(msg)
		return m, nil

	case sessionLoadedMsg:
		m.handleSessionLoaded(msg)
		return m, nil

	case skillInspectedMsg:
		m.handleSkillInspected(msg)
		return m, nil

	default:
		if handled, cmd := m.handleOpsMsg(msg); handled {
			return m, cmd
		}
		if !m.streaming && m.activeHITL == nil && m.focus == focusComposer {
			var cmd tea.Cmd
			m.composer, cmd = m.composer.Update(msg)
			return m, cmd
		}
	}
	return m, nil
}

// View declaratively composes the 6 workstation zones into a Bubble Tea v2 tea.View.
func (m Model) View() tea.View {
	w := max(m.width, 48)
	var rows []string
	rows = append(rows,
		m.renderTopBar(w),
		m.renderTelemetryRibbon(w),
	)
	if m.showHero() {
		rows = append(rows, m.renderHeroCard(w))
	}

	middle := m.renderWorkspace(w)
	deck := m.renderCommandDeck(w)
	rows = append(rows, middle, deck)

	v := tea.NewView(strings.Join(rows, "\n"))
	v.AltScreen = true
	if m.nativeSelect {
		v.MouseMode = tea.MouseModeNone
	} else {
		v.MouseMode = tea.MouseModeCellMotion
	}
	v.WindowTitle = "Vraxter Workstation // v1.3"
	v.BackgroundColor = theme.TuiBg
	v.ForegroundColor = theme.Ivory
	v.Cursor = m.hardwareCursor(w, middle)
	return v
}

func (m Model) refreshTickCmd() tea.Cmd {
	return tea.Tick(m.refreshInterval, func(t time.Time) tea.Msg {
		return refreshTickMsg(t)
	})
}

func animTickCmd() tea.Cmd {
	return tea.Tick(animFrameStep, func(t time.Time) tea.Msg {
		return animTickMsg(t)
	})
}
