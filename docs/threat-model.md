# TrustGraph threat model

Version 0.1 — covers phases 0–2. Update as phases land.

## Assets

- Integrity of analysis output (reports, findings, exit codes).
- The host filesystem and credentials of whoever runs TrustGraph.
- TrustGraph's own reputation: a false "clean" is the worst output.

## Trust boundaries

Everything TrustGraph reads is **untrusted input**:

| Input | Primary risk |
| ----- | ------------ |
| Manifests (`package.json`) | Giant/malformed files; misleading names; script fields that MUST NOT be executed |
| Lockfiles | Crafted graphs: cycles, path explosion, unresolved refs, duplicate identities |
| SBOM documents | Invalid schema; unresolved refs; oversized docs; embedded URLs that must never be fetched |
| Registry/advisory responses | Compromised or malformed data; oversized responses; attempted downgrade to "no vulns" |
| Provenance attestations | Forged/unsigned/mismatched claims; expired certs |
| Config files / CLI args | Path escapes; secret exfiltration via echo |
| Cache contents | Poisoned or stale entries presented as fresh |

## Security invariants

1. **No execution.** Input is parsed as data, always. No
   `eval`/`new Function`/`require` of input-derived paths; no spawning
   install scripts; `node_modules` is never read.
2. **Bounded input.** Size/count/depth/response caps with explicit
   diagnostics when limits are hit. Limits are configurable.
3. **No implicit network.** Adapters only call configured sources
   through an injected, allowlisted client with timeouts and response
   caps. `--offline` guarantees zero sockets.
4. **Path confinement.** Reads stay under the project root; symlinks
   not followed by default; no writes outside explicit output paths.
5. **No silent clean.** A failed/stale/disabled source appears in
   `coverage`; absence of evidence is never evidence of absence.
6. **No secret leakage.** Reports contain digests and bounded metadata
   only; CLI never prints env vars; stderr/stdout separated.

## Known limitations (stated, not hidden)

- `reported` confidence means "the source claimed it" — lockfiles and
  advisories can be wrong.
- Advisory matching depends on the source's affected-range data;
  gaps in the feed are gaps in findings (surfaced via coverage).
- Provenance verification proves what the *signer* claims, not that
  code is benign — and only to the documented verification depth.
- TrustGraph is not a malware sandbox or code scanner.

## Dependency posture

Minimal, pinned, audited. Zero runtime deps in `core`. Each new
dependency requires an ADR justification.
