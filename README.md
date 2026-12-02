# Vraxter UI (`github.com/vraxter/ui`)

Official Apache-2.0 operational interfaces for **Vraxter Core v1.0.0** — providing a shared hardened gRPC client (`UDS` + `mTLS 1.3`), the calibrated **Obsidian, Anodized Titanium & Brushed Copper** design system, an embeddable native Go Terminal UI (`Bubble Tea v2` + `Lip Gloss v2`), and an embeddable static Web UI (`//go:embed`).

> **Protocol Boundary:** Under the Apache-2.0 **Protocol & Interface Exception** of `vraxter-core`, `github.com/vraxter/ui` imports **only** `github.com/vraxter/core/pkg/api/v1` and never links `vraxter-core/internal/*`.

---

## Architecture

```text
github.com/vraxter/ui
├── theme/             # Single source of truth: Obsidian/Titanium/Copper tokens, CSS vars & Chroma v2 style
├── rpc/               # Unified gRPC client (UDS + mTLS 1.3, x-tenant-id/x-vertical-id metadata, 6 services)
├── tui/               # Embeddable Bubble Tea v2 + Lip Gloss v2 operator console (tui.Run)
├── web/               # Embeddable static Web UI via //go:embed all:dist (web.Assets)
└── cmd/vraxter-ui/    # Optional standalone CLI for local development & live preview
```

---

## Packages & Library Usage

### 1. Design System & Chroma Syntax Theme (`theme`)

All terminal styles, CSS custom properties (`theme.ExportCSSVars()`), and syntax highlighting rules (`theme.ChromaStyleXML()`, `theme.ChromaStyle()`) originate from [theme/tokens.go](theme/tokens.go) and [theme/chroma.go](theme/chroma.go):

- **Titanium & Obsidian Chassis:** `Void` (`#07080A`), `Obsidian` (`#0B0D10`), `TitaniumDark` (`#13161B`), `TitaniumMid` (`#1C2028`), `TitaniumLight` (`#2A303C`).
- **Brushed & Burnished Copper (Identity & Active Focus):** `CopperSpecular` (`#F7D4B2`), `CopperLight` (`#E2A576`), `Copper` (`#C87D4B`), `CopperMid` (`#A65E30`), `CopperDeep` (`#6E3918`), `CopperLine` (`#35241A`), `CopperLineStrong` (`#70533E`).
- **Optical Sapphire (Telemetry, Topology & Transport):** `SapphireBright` (`#5B8FD9`), `SapphireMid` (`#2C548E`), `SapphireDeep` (`#102342`).
- **Status Micro-LEDs:** `LedEmerald` (`#3CE68A`), `LedEmeraldGlow` (`#00CC55`), `LedAmber` (`#F5A623`), `LedCrimson` (`#FF5252`).
- **Editorial Typography:** `Ivory` (`#F4F1EA`), `Stone` (`#B8B5AE`), `Ash` (`#868991`, calibrated `>= 5.2:1` contrast), `Slate` (`#454952`, dividers/borders only).

### 2. Unified gRPC Client (`rpc`)

Connect over local Unix Domain Socket (`unix:///run/vraxter.sock`) or mutual TLS 1.3 (`mtls://host:port` with mandatory `tls.VersionTLS13`, explicit `RootCAs`, and client X.509 cert/key):

```go
client, err := rpc.Dial(ctx, rpc.Config{
    Endpoint: "unix:///run/vraxter.sock",
    Scope: rpc.Scope{
        TenantID:   "default",
        VerticalID: "vraxter-sentinel",
    },
})
if err != nil {
    return err
}
defer client.Close()

health, err := client.GetHealth(ctx)
```

Every unary and streaming RPC automatically attaches `x-tenant-id` and `x-vertical-id` outgoing gRPC metadata and covers all 8 `vraxter.v1` services: `ConfigService`, `EventService`, `ApprovalService`, `SkillService` (including `ListSkills`), `AuditService`, `SessionService`, `TopologyService` (`UpsertSnapshot`, `QueryBlastRadius`, `GetNode`), and `PlaybookService` (`SavePlaybook`, `PromoteSession`, `SearchPlaybooks`).

### 3. Embeddable TUI (`tui`) & Web Assets (`web`)

Embed the TUI directly inside `vraxter tui`:

```go
err := tui.Run(ctx, tui.Options{
    Transport: rpc.Config{
        Endpoint: "unix:///run/vraxter.sock",
        Scope:    rpc.Scope{TenantID: "default", VerticalID: "vraxter-sentinel"},
    },
    RefreshInterval: 5 * time.Second,
})
```

Serve the embedded static Web UI via `net/http`:

```go
assets, err := web.Assets()
// http.FileServer(http.FS(assets))
```

### 4. Standalone Preview Binary (`cmd/vraxter-ui`)

```bash
# Local UDS
CGO_ENABLED=0 go run ./cmd/vraxter-ui --endpoint unix:///run/vraxter.sock --tenant default --vertical vraxter-sentinel

# Remote mTLS 1.3
CGO_ENABLED=0 go run ./cmd/vraxter-ui \
  --endpoint mtls://127.0.0.1:8443 \
  --ca ./certs/ca.crt --cert ./certs/client.crt --key ./certs/client.key \
  --server-name localhost --tenant default --vertical vraxter-sentinel
```

---

## Development & Verification

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -cover -count=1 ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution guardrails and vulnerability reporting.
