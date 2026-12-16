# Security policy

## Reporting a vulnerability

TrustGraph is a supply-chain security tool; vulnerabilities in it are
taken seriously. Please **do not** open public issues for suspected
security problems.

Report privately to the maintainer via GitHub private vulnerability
reporting (Security → Report a vulnerability), including:

- the affected version/commit
- a minimal input or invocation that demonstrates the issue
- the impact (e.g. parser crash on crafted SBOM, path escape in
  FileReader, report tampering)

Expect acknowledgement within a few days. If the issue is confirmed we
will coordinate a fix and disclosure timeline with you.

## Scope notes

- Threat boundaries and invariants are documented in
  [`docs/threat-model.md`](docs/threat-model.md).
- TrustGraph never executes code found in inputs and never evaluates
  package scripts; findings about missing sandboxing of input content
  are in scope only where they contradict the threat model.
- Denial-of-service via resource exhaustion is bounded by design (file
  size caps, path/depth limits); reports should demonstrate the bound
  being exceeded.
