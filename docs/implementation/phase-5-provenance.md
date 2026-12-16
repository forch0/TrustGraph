# Phase 5 — Provenance verification

**Status:** Not started · **Depends on:** Phase 2

## Problem and context

Provenance attestations claim how an artifact was built (SLSA /
in-toto). TrustGraph orchestrates verification and normalises results
— it does **not** invent cryptography. The phase's honesty contract:
state *what depth of verification ran* (structure → claims → signature
→ trust), never imply more than was performed.

## Scope

### In scope

- New package `packages/provenance` (`@trustgraph/provenance`).
- Parse **in-toto Statement** envelopes (SLSA Provenance v1
  predicate) from JSON files / DSSE envelopes.
- Structural + schema validation (statement type, subject digests,
  predicate type/version).
- Claims extraction: builder id, source repo + ref/digest, build
  invocation timestamps → evidence details.
- Signature verification via a maintained library (evaluate
  sigstore-js / `@sigstore/verify` for DSSE + bundle verification;
  if immature, verify DSSE envelope structure and expose a
  `VerifierPlugin` seam — decision recorded in ADR).
- **Verification result model with explicit depth:**

  ```ts
  type VerificationDepth =
    | "structure"        // parsed + schema-valid
    | "signature"        // cryptographic signature valid
    | "trusted-identity"; // signature + identity matches trust policy

  interface ProvenanceVerification {
    subjectDigest: string;
    status: "verified" | "invalid" | "untrusted" | "missing" | "unverifiable";
    depth: VerificationDepth;      // how far verification actually ran
    claims?: { builderId?: string; sourceRepo?: string; sourceDigest?: string };
    trustPolicyId?: string;
    diagnostics: Diagnostic[];
  }
  ```

- Trust policy config: expected repo URI, allowed builder identities
  (certificate subject / OIDC issuer patterns), required depth.

### Out of scope

- Rekor transparency-log verification (document as known gap unless
  sigstore-js makes it trivial — claims may be verified without log
  inclusion; label depth accordingly).
- Custom crypto of any kind.
- Verifying artifacts fetched from registries (local files only).

## Contracts

```ts
interface ProvenanceVerifier {
  id: string;
  verify(attestation: RawAttestation, policy: TrustPolicy):
    Promise<ProvenanceVerification>;
}
```

`RawAttestation` is injected file content (FileReader, size-capped) —
never fetched implicitly. Attestation ↔ component linkage is via
subject digest declared in config/input mapping.

## Evidence semantics

- `kind: "provenance"`; `confidence: "verified"` **only** when depth ≥
  `signature` under a matched trust policy; otherwise `"reported"`
  (parses but unverified) or `"unknown"` (unparsable/missing).
- Invalid signature → status `invalid` (hard failure evidence), not
  merely absent.
- Missing attestation → `missing` — a distinct state, never merged
  with `unverifiable`.

## Failure cases

- Malformed envelope → `unverifiable` + parse diagnostics.
- Valid structure, bad signature → `invalid` (severe finding, not a
  shrug).
- Valid signature, signer outside trust policy → `untrusted` —
  signature validity ≠ signer trustworthiness (spec requirement).
- Claims mismatch (wrong repo/builder) → `untrusted` + specific
  diagnostic naming the mismatched claim.
- Expired certificate → `untrusted`, diagnostic carries expiry.
- No attestation supplied for artifact requiring one → `missing`;
  policy decides severity downstream.

## Acceptance criteria

- The five statuses + three depths are all producible from fixtures
  and all distinguishable in output.
- Signature checks (if integrated) run through maintained libraries —
  zero hand-rolled verification.
- Verification depth is printed in every provenance result.

## Tests and fixtures

- Fixtures: valid SLSA v1 statement, DSSE-wrapped statement, corrupt
  envelope, wrong-predicate statement, claims-mismatch case, unsigned
  (structure-only) case.
- Verifier seam mocked for signature paths not covered by real
  fixtures.
- Tests assert depth labels, not just pass/fail.

## Documentation updates

- `docs/provenance.md`: trust model, what each depth means, exactly
  which guarantees are/aren't provided (incl. Rekor gap),
  configuration reference.
- ADR: verification library choice + depth model.

## Security considerations

- This is the security-critical package: established libs only, all
  crypto delegated.
- Never label an artifact trusted because a document merely exists
  (spec FR-05).
- Attestation files are untrusted input — size caps, schema first.

## Exit criteria (spec §17)

Valid, invalid, untrusted, missing, and unverifiable cases are
distinguished, and the depth of verification performed is stated
rather than implied.
