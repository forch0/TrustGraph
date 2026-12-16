# ADR 0006: Provenance verification depth model and crypto delegation

**Status:** accepted · **Date:** 2026-12-16

## Context

Phase 5 needs SLSA/in-toto verification without claiming more trust
than was actually established. The obvious library, sigstore-js,
verifies Fulcio keyless signatures against Rekor — but it pulls TUF
trust-root material over the network, which conflicts with the
local-first rule and cannot run in the determinism-gated CI.

## Decision

Three explicit verification depths, always reported:

1. **structure** — DSSE/in-toto/SLSA structural validation, in-tree.
2. **signature** — DSSE signature verified via `node:crypto` against a
   configured PEM public key. Real cryptography, zero hand-rolled
   verification, fully offline.
3. **trusted-identity** — signature + signer identity (`keyId`/
   `issuer`/`subject`) + claims (builder id, source repo) matched
   against a `TrustPolicy`.

Sigstore keyless verification (Fulcio/Rekor) is deferred behind a
`VerifierPlugin` seam rather than baked in — Rekor transparency-log
inclusion is documented as an unprovided guarantee in
`docs/provenance.md`.

## Consequences

- `--offline` and deterministic CI remain intact; no network trust
  roots are fetched implicitly.
- A DSSE envelope signed by a configured key verifies end-to-end with
  real crypto today; sigstore bundles can be integrated later without
  changing the result model.
- `depth` is optional in the result type — a verification that failed
  at parse time reports *no* depth, never a misleading "structure".
