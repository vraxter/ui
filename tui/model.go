package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/harmonica"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

type snapshotMsg struct {
	health    *vraxterv1.HealthStatus
	config    *vraxterv1.GetConfigResponse
	err       error
	fetchedAt time.Time
}

type refreshTickMsg time.Time

// Model is the decoupled Bubble Tea v2 root state connected to rpc.Client.
// It serves as the operational foundation for the full multi-panel console.
type Model struct {
	ctx             context.Context
	client          *rpc.Client
	scope           rpc.Scope
	refreshInterval time.Duration

	width  int
	height int

	loading   bool
	health    *vraxterv1.HealthStatus
	config    *vraxterv1.GetConfigResponse
	lastErr   error
	updatedAt time.Time

	spring    harmonica.Spring
	pulsePos  float64
	pulseVel  float64
	quitting  bool
	stylesSet baseStyles
}

type baseStyles struct {
	header   lipgloss.Style
	card     lipgloss.Style
	brand    lipgloss.Style
	meta     lipgloss.Style
	label    lipgloss.Style
	value    lipgloss.Style
	footer   lipgloss.Style
	emerald  lipgloss.Style
	amber    lipgloss.Style
	crimson  lipgloss.Style
	sapphire lipgloss.Style
	divider  lipgloss.Style
}

func newBaseStyles() baseStyles {
	return baseStyles{
		header: lipgloss.NewStyle().
			Background(theme.HeaderBg).
			Foreground(theme.Ivory).
			Padding(0, 2).
			Bold(true),
		card: lipgloss.NewStyle().
			Background(theme.TitaniumDark).
			Foreground(theme.Ivory).
			Border(lipgloss.RoundedBorder()).
			BorderForeground(theme.CopperLineStrong).
			Padding(1, 2),
		brand:    lipgloss.NewStyle().Foreground(theme.Copper).Bold(true),
		meta:     lipgloss.NewStyle().Foreground(theme.Ash),
		label:    lipgloss.NewStyle().Foreground(theme.Stone).Width(18),
		value:    lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true),
		footer:   lipgloss.NewStyle().Background(theme.CommandDeckBg).Foreground(theme.Ash).Padding(0, 2),
		emerald:  lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true),
		amber:    lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true),
		crimson:  lipgloss.NewStyle().Foreground(theme.LedCrimson).Bold(true),
		sapphire: lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true),
		divider:  lipgloss.NewStyle().Foreground(theme.Slate),
	}
}

// NewModel creates the baseline operational Bubble Tea v2 model bound to client.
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
	return Model{
		ctx:             ctx,
		client:          client,
		scope:           scope,
		refreshInterval: interval,
		width:           92,
		height:          24,
		loading:         true,
		spring:          harmonica.NewSpring(harmonica.FPS(60), 6.0, 0.9),
		stylesSet:       newBaseStyles(),
	}
}

// Init kicks off the initial GetHealth + GetConfig fetch and schedules polling.
func (m Model) Init() tea.Cmd {
	return tea.Batch(m.fetchSnapshotCmd(), m.tickCmd())
}

// Update handles keyboard shortcuts, resize events, and daemon snapshots.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "ctrl+c", "esc":
			m.quitting = true
			return m, tea.Quit
		case "r":
			m.loading = true
			return m, m.fetchSnapshotCmd()
		}
	case snapshotMsg:
		m.loading = false
		m.updatedAt = msg.fetchedAt
		m.lastErr = msg.err
		if msg.err == nil {
			m.health = msg.health
			m.config = msg.config
		}
		m.pulsePos, m.pulseVel = m.spring.Update(m.pulsePos, m.pulseVel, 1.0)
		return m, nil
	case refreshTickMsg:
		return m, tea.Batch(m.fetchSnapshotCmd(), m.tickCmd())
	}
	return m, nil
}

// View renders the Obsidian, Titanium & Brushed Copper operational status surface.
func (m Model) View() tea.View {
	s := m.stylesSet
	transport := "disconnected"
	if m.client != nil {
		transport = fmt.Sprintf("%s · %s", strings.ToUpper(string(m.client.Transport())), m.client.Endpoint())
	}
	header := s.header.Render(fmt.Sprintf(
		"%s  %s  %s",
		s.brand.Render("VRAXTER"),
		s.meta.Render("OPERATOR CONSOLE"),
		s.sapphire.Render("["+transport+"]"),
	))

	var body strings.Builder
	fmt.Fprintf(&body, "%s %s\n", s.label.Render("Scope:"), s.value.Render(fmt.Sprintf("%s / %s", m.scope.TenantID, defaultDash(m.scope.VerticalID))))

	switch {
	case m.loading && m.health == nil:
		body.WriteString(s.meta.Render("Querying vraxterd GetHealth & GetConfig..."))
	case m.lastErr != nil:
		fmt.Fprintf(&body, "%s %s\n", s.label.Render("Status:"), s.crimson.Render("● DISCONNECTED"))
		fmt.Fprintf(&body, "%s %s", s.label.Render("Error:"), s.crimson.Render(m.lastErr.Error()))
	default:
		statusBadge := s.crimson.Render("● STOPPED")
		if m.health.GetRunning() {
			statusBadge = s.emerald.Render("● RUNNING")
		}
		modeBadge := s.sapphire.Render("LOCAL_LAN")
		if m.health.GetAirgapMode() {
			modeBadge = s.emerald.Render("AIRGAP")
		}
		auditBadge := s.crimson.Render("INVALID")
		if m.health.GetAuditValid() {
			auditBadge = s.emerald.Render(fmt.Sprintf("VERIFIED (%d entries)", m.health.GetAuditEntries()))
		}
		circuit := defaultDash(m.health.GetCognitiveCircuit())
		circuitStyle := s.emerald
		if strings.EqualFold(circuit, "half_open") {
			circuitStyle = s.amber
		} else if strings.EqualFold(circuit, "open") {
			circuitStyle = s.crimson
		}

		fmt.Fprintf(&body, "%s %s\n", s.label.Render("Daemon:"), statusBadge)
		fmt.Fprintf(&body, "%s %s\n", s.label.Render("Isolation Mode:"), modeBadge)
		fmt.Fprintf(&body, "%s %s\n", s.label.Render("Audit Chain:"), auditBadge)
		fmt.Fprintf(&body, "%s %s\n", s.label.Render("Cognitive Circuit:"), circuitStyle.Render(circuit))
		if m.config != nil {
			fmt.Fprintf(&body, "%s %s", s.label.Render("Config Snapshot:"), s.meta.Render(fmt.Sprintf("%d bytes (sanitized)", len(m.config.GetConfigJson()))))
		}
	}

	cardWidth := min(max(m.width-4, 48), 96)
	card := s.card.Width(cardWidth).Render(body.String())

	ts := "pending"
	if !m.updatedAt.IsZero() {
		ts = m.updatedAt.UTC().Format(time.RFC3339)
	}
	footer := s.footer.Render(fmt.Sprintf("r refresh  ·  q / ctrl+c quit  ·  sync %s", ts))

	content := strings.Join([]string{header, "", card, "", footer}, "\n")
	v := tea.NewView(content)
	v.AltScreen = true
	v.WindowTitle = "Vraxter Operator Console"
	v.BackgroundColor = theme.TuiBg
	v.ForegroundColor = theme.Ivory
	return v
}

func (m Model) fetchSnapshotCmd() tea.Cmd {
	client := m.client
	parentCtx := m.ctx
	return func() tea.Msg {
		if client == nil {
			return snapshotMsg{err: rpc.ErrUnavailable, fetchedAt: time.Now().UTC()}
		}
		callCtx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
		defer cancel()

		health, err := client.GetHealth(callCtx)
		if err != nil {
			return snapshotMsg{err: err, fetchedAt: time.Now().UTC()}
		}
		cfg, err := client.GetConfig(callCtx)
		if err != nil {
			return snapshotMsg{health: health, err: err, fetchedAt: time.Now().UTC()}
		}
		return snapshotMsg{health: health, config: cfg, fetchedAt: time.Now().UTC()}
	}
}

func (m Model) tickCmd() tea.Cmd {
	return tea.Tick(m.refreshInterval, func(t time.Time) tea.Msg {
		return refreshTickMsg(t)
	})
}

func defaultDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}
