# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` (`main`) | Yes |

## Security Boundaries of `vraxter/ui`

`github.com/vraxter/ui` is an unprivileged client interface layer communicating with `vraxterd` strictly over the `vraxter.v1` gRPC protocol:

- **Mutual TLS 1.3 Enforcement:** All TCP connections enforce `tls.VersionTLS13`, explicit `RootCAs`, and client X.509 certificate authentication. `InsecureSkipVerify` is prohibited and rejected by design.
- **Local Socket Transport:** Unix Domain Sockets (`unix://`) rely on kernel-enforced OS PeerCred authentication inside `vraxterd`.
- **Sanitized Error Propagation:** Client errors never embed private key material, raw certificate payloads, or host-internal filesystem secrets.
- **Zero Core-Internal Coupling:** `vraxter/ui` imports only `github.com/vraxter/core/pkg/api/v1` under the Apache-2.0 Protocol & Interface Exception and never links `github.com/vraxter/core/internal/*`.

## Reporting a Vulnerability

Please report suspected security issues privately to **security@vraxter.io**. Do not open public GitHub issues containing exploits, TLS bypasses, terminal escape injection PoCs, or credential leakage reproductions.

### Response Targets

- **Acknowledgment:** Within 48 hours.
- **Initial Triage & Severity Assessment:** Within 5 business days.
- **Fix & Coordinated Disclosure:** Within 30 days for Critical/High findings; within 60 days for Medium/Low findings.
