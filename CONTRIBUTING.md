# Contributing to Vraxter UI

Thank you for contributing to `github.com/vraxter/ui`. All contributions are licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).

## Engineering Guardrails

Every pull request must satisfy all automated checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

1. **License & API Boundary (Apache-2.0 Exception):**
   - You may import `github.com/vraxter/core/pkg/api/v1` only.
   - Importing `github.com/vraxter/core/internal/*` or any AGPL-only package from `vraxter-core` is strictly forbidden and blocked by CI.
2. **Pure Go Static Builds (`CGO_ENABLED=0`):**
   - Every build, test, and cross-compilation target (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`) must succeed with `CGO_ENABLED=0`.
3. **File Size Discipline (`<= 350` LOC):**
   - Every non-test `.go` file must remain at or below `350` lines. Split cohesive helpers into dedicated files before approaching the ceiling.
4. **Test Coverage (`>= 85 %`):**
   - `rpc/` and `theme/` must maintain at least `85.0 %` statement coverage under `go test -race -cover`.
5. **Single Source of Truth for Design Tokens:**
   - All terminal styles, Chroma syntax rules, and CSS variables must derive exclusively from `theme/tokens.go` and `theme/chroma.go`. Do not hardcode arbitrary hex values or external syntax themes.
6. **Zero Secret / Key Commits:**
   - Never commit private keys, certificates (`*.key`, `*.pem`, `*.crt`, `*.p12`), or compiled binaries.

## Local Development Workflow

When developing locally alongside a sibling `../vraxter-core` checkout, `go.mod` resolves `github.com/vraxter/core` via its local `replace` directive:

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -cover -count=1 ./...
CGO_ENABLED=0 go build ./cmd/vraxter-ui
```

For security issues, follow [SECURITY.md](SECURITY.md).
