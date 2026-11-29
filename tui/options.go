// Package tui provides the embeddable Bubble Tea v2 + Lip Gloss v2 terminal
// operator console for Vraxter Core.
package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vraxter/ui/rpc"
)

// DefaultRefreshInterval controls background health/config polling when unset.
const DefaultRefreshInterval = 5 * time.Second

// Options configures tui.Run and embeds seamlessly into `vraxter tui`.
type Options struct {
	// Transport configures the UDS or mTLS 1.3 connection to vraxterd.
	Transport rpc.Config

	// Scope optionally overrides Transport.Scope when TenantID or VerticalID is set.
	Scope rpc.Scope

	// RefreshInterval sets how often health and config snapshots refresh.
	RefreshInterval time.Duration

	// Client optionally supplies an already-connected *rpc.Client. When set,
	// tui.Run uses it directly without closing it on exit.
	Client *rpc.Client

	// ProgramOptions appends extra Bubble Tea v2 program options (e.g., for testing).
	ProgramOptions []tea.ProgramOption
}

// Normalize validates Options, merges Scope overrides, and fills defaults.
func (o Options) Normalize() (Options, error) {
	out := o
	if strings.TrimSpace(out.Scope.TenantID) != "" {
		out.Transport.Scope.TenantID = out.Scope.TenantID
	}
	if strings.TrimSpace(out.Scope.VerticalID) != "" {
		out.Transport.Scope.VerticalID = out.Scope.VerticalID
	}
	normScope, err := out.Transport.Scope.Normalize()
	if err != nil {
		return Options{}, err
	}
	out.Scope = normScope
	out.Transport.Scope = normScope

	if out.RefreshInterval <= 0 {
		out.RefreshInterval = DefaultRefreshInterval
	}
	if out.Client == nil && strings.TrimSpace(out.Transport.Endpoint) == "" {
		return Options{}, fmt.Errorf("tui: either Client or Transport.Endpoint is required")
	}
	return out, nil
}
