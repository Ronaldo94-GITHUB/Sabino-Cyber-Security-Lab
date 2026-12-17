# Platform Architecture

```mermaid
flowchart TD
    A[Secure Platform Executor] --> B[Platform Orchestrator]
    B --> C[Password Audit]
    B --> D[Authentication Simulator]
    B --> E[Security Risk Engine]
    E --> F[HTML Report]
    E --> G[Security Dashboard]
    F --> H[Evidence Manifest]
    G --> H
    H --> I[Security Hardening]
    I --> J{Validation}
    J -->|PASS| K[Secure Acceptance Report]
    J -->|FAIL| L[Reject Acceptance]
```

## Execution boundaries

The platform processes synthetic data locally.

Each execution creates an independent evidence
directory.

The recommended secure executor requires
hardening validation before issuing its
secure acceptance report.

The original orchestrator remains available
for compatibility but does not automatically
enforce the additional hardening layer.

## Trust model

The evidence directory is assumed to be controlled.

SHA256 checks detect changes relative to the
expected manifest but do not establish the
identity of its author.

Concurrent malicious filesystem changes are
outside the current security guarantees.
