package tui

import (
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/rpc"
)

// focusZone tracks which region currently owns keyboard focus.
type focusZone string

const (
	focusComposer  focusZone = "COMPOSER"
	focusViewport  focusZone = "TRANSCRIPT"
	focusInspector focusZone = "INSPECTOR"
	focusDecision  focusZone = "DECISION BRIDGE"
)

// inspectorTab identifies the active tab inside the Ctrl+B tactical panel.
type inspectorTab int

const (
	tabTopo inspectorTab = iota
	tabRoom
	tabSysQuota
)

// decisionChoice identifies the selected action in the HITL Decision Bridge.
type decisionChoice int

const (
	decisionAccept decisionChoice = iota
	decisionReject
	decisionAmend
)

// entryKind discriminates timeline feed entries in the central viewport.
type entryKind string

const (
	entryUser       entryKind = "user"
	entrySupervisor entryKind = "supervisor"
	entrySpecialist entryKind = "specialist"
	entryStrategy   entryKind = "strategy"
	entryPreFlight  entryKind = "preflight"
	entryHITL       entryKind = "hitl"
	entryNotice     entryKind = "notice"
	entryHelp       entryKind = "help"
)

// forensicReceipt summarizes execution provenance beneath completed turns.
type forensicReceipt struct {
	Tokens    int
	LatencyMS int64
	Skills    int
	LedgerSeq uint64
}

// preFlightData carries the WASM/Wazero pre-flight split-card metadata.
type preFlightData struct {
	SkillName   string
	Language    string
	CodeSnippet string
	Digest      string
	SigVerified bool
	FuelOK      bool
}

// pendingHITL unifies a pending ApprovalTicket or ExecutionPlan requiring confirmation.
type pendingHITL struct {
	IsPlan      bool
	Approval    *vraxterv1.ApprovalTicket
	Plan        *vraxterv1.ExecutionPlan
	SessionID   string
	Capability  string
	ActionHash  string
	Target      string
	Identifier  string
	RequestedBy string
	Rationale   string
}

// feedEntry represents one rendered block inside the central transcript viewport.
type feedEntry struct {
	Kind      entryKind
	Author    string
	Timestamp time.Time
	Body      string
	Severity  string
	Receipt   *forensicReceipt
	Plan      *vraxterv1.ExecutionPlan
	PreFlight *preFlightData
	HITL      *pendingHITL
}

// telemetryMetrics holds live daemon telemetry synced exclusively from rpc.Client.
type telemetryMetrics struct {
	Mode               string
	Provider           string
	Model              string
	TokensUsed         int
	TokensMax          int
	FastQueueDepth     int
	FastQueueCap       int
	SlowQueueDepth     int
	SlowQueueCap       int
	LedgerSeq          uint64
	LedgerValid        bool
	DualSinkConsistent bool
	CircuitState       string
	LicenseStatus      string
	IsolationMode      string
	ActiveRunners      int
	PeakWasmMemBytes   uint64
	LastFuelConsumed   uint64
	ObjectivesCount    int
	CapabilitiesCount  int
	ConfigVersion      int
	ConfigValidation   string
	RevocationsCount   int
	RBACBindings       []rbacBindingView
}

type rbacBindingView struct {
	PrincipalID string
	Role        string
}

// Typed Bubble Tea messages emitted by async gRPC commands and timers.
type snapshotMsg struct {
	health         *vraxterv1.HealthStatus
	config         *vraxterv1.GetConfigResponse
	approvals      []*vraxterv1.ApprovalTicket
	sessions       []*vraxterv1.Session
	auditVerify    *vraxterv1.VerifyChainResponse
	objectives     []rpc.ObjectiveSummary
	capabilities   []rpc.CapabilitySummary
	configVersions []rpc.ConfigVersionSummary
	revocations    []rpc.RevocationSummary
	err            error
	fetchedAt      time.Time
}

type telemetryStreamReadyMsg struct {
	ch <-chan telemetryStreamPacket
}

type telemetryStreamPacket struct {
	event *vraxterv1.TelemetryEvent
	err   error
}

type telemetryEventMsg struct {
	event *vraxterv1.TelemetryEvent
	ch    <-chan telemetryStreamPacket
}

type telemetryEndedMsg struct {
	err error
}

type converseStreamPacket struct {
	event *vraxterv1.ConverseProgressEvent
	resp  *vraxterv1.ConverseResponse
	err   error
	done  bool
}

type converseStreamStartedMsg struct {
	streamID int
	ch       <-chan converseStreamPacket
}

type converseProgressMsg struct {
	streamID int
	event    *vraxterv1.ConverseProgressEvent
	ch       <-chan converseStreamPacket
}

type converseDoneMsg struct {
	streamID  int
	resp      *vraxterv1.ConverseResponse
	err       error
	latencyMS int64
}

type approvalResolvedMsg struct {
	approvalID string
	decision   string
	resp       *vraxterv1.ResolveApprovalResponse
	err        error
}

type auditVerifiedMsg struct {
	resp *vraxterv1.VerifyChainResponse
	err  error
}

type blastRadiusMsg struct {
	rootNode string
	result   rpc.BlastRadiusResult
	err      error
}

type sessionLoadedMsg struct {
	session *vraxterv1.Session
	created bool
	err     error
}

type skillInspectedMsg struct {
	skill *vraxterv1.SkillInfo
	err   error
}

type skillsListedMsg struct {
	skills []*vraxterv1.SkillInfo
	err    error
}

type playbooksSearchedMsg struct {
	query     string
	playbooks []*vraxterv1.Playbook
	err       error
}

type playbookSavedMsg struct {
	playbook *vraxterv1.Playbook
	err      error
}

type auditQueriedMsg struct {
	entries []*vraxterv1.AuditEntry
	err     error
}

type objectivesListedMsg struct {
	objectives []rpc.ObjectiveSummary
	err        error
}

type capabilitiesListedMsg struct {
	capabilities []rpc.CapabilitySummary
	err          error
}

type skillExecutedMsg struct {
	skillName  string
	resultJSON []byte
	err        error
}

type objectiveMutatedMsg struct {
	action     string
	resultJSON []byte
	err        error
}

type evidenceExportedMsg struct {
	objectiveID string
	bundleJSON  []byte
	err         error
}

type configHistoryMsg struct {
	versions []rpc.ConfigVersionSummary
	err      error
}

type configDiffMsg struct {
	fromVer int32
	toVer   int32
	diffs   []rpc.ConfigDiffSummary
	err     error
}

type configRolledBackMsg struct {
	version rpc.ConfigVersionSummary
	err     error
}

type revocationsListedMsg struct {
	revocations []rpc.RevocationSummary
	err         error
}

type revocationCreatedMsg struct {
	record rpc.RevocationSummary
	err    error
}

type refreshTickMsg time.Time
type animTickMsg time.Time
