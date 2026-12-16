# Provenance verification

`@trustgraph/provenance` verifies SLSA / in-toto attestations with one
load-bearing rule: **the output always states how deep verification
actually ran.** An attestation that merely parses is never presented
as cryptographically verified.

## The depth model

```
structure → signature → trusted-identity
```

| Depth | What was proven |
| --- | --- |
| `structure` | The document is a well-formed DSSE envelope and/or in-toto Statement carrying a SLSA provenance predicate (v1 or v0.2). Nothing cryptographic happened. |
| `signature` | A DSSE signature over the statement verified cryptographically — via a configured public key (`policy.signers[].publicKeyPem`, verified with `node:crypto`) or a `VerifierPlugin`. |
| `trusted-identity` | Signature valid **and** the signer identity (`keyId`/`issuer`/`subject`) matches the policy **and** the extracted claims (builder id, source repo) match. |

`ProvenanceVerification.depth` is the deepest level *completed* —
absent when even structure failed.

## Statuses

| Status | Meaning |
| --- | --- |
| `verified` | Meets the policy's `requiredDepth`. |
| `invalid` | A signature check ran and **failed cryptographically**. Hard failure, distinct from absent evidence. |
| `untrusted` | Signature valid but signer identity or claims fall outside the trust policy. A valid signature does not imply a trustworthy signer. |
| `missing` | No attestation was supplied. |
| `unverifiable` | The required depth could not be attempted (unparseable, no envelope, no verification channel configured). |

## What is *not* provided (honest gaps)

- **Rekor transparency-log inclusion** is not checked. A signature can
  verify without log inclusion; that gap is a known limitation, not a
  silent one.
- **Fulcio keyless identity** requires network trust roots (TUF) and
  is out of scope for the built-in verifier — it belongs behind the
  `VerifierPlugin` seam (`verifySignature` receives the parsed DSSE
  envelope and returns the signer identity).
- **No hand-rolled crypto.** All signature verification is delegated
  to `node:crypto`; sigstore-specific bundle verification is expected
  via plugin.

## Configuration

```jsonc
// trustgraph.config.json
{
  "trust": {
    "id": "release-policy",
    "requiredDepth": "trusted-identity",
    "signers": [
      { "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n…", "keyId": "ci-release-key" }
    ],
    "builderIds": ["github.com/actions"],
    "sourceRepo": "github.com/acme/demo-shop",
    "attestations": ["attestation.slsa.json"]   // verified during `analyze`
  }
}
```

- `requiredDepth: "structure"` accepts any well-formed statement
  (useful for collecting claims without trust claims).
- `"signature"` requires a real DSSE envelope plus a working
  verification channel.
- `"trusted-identity"` additionally enforces signer identity and the
  `builderIds`/`sourceRepo` claim matchers.

## CLI

```console
$ trustgraph provenance verify attestation.slsa.json
Attestation: attestation.slsa.json
Status: verified · depth reached: structure (required: structure)
Subject: sha256:ab12…
Builder: https://github.com/actions/runner
Source: https://github.com/acme/demo-shop
```

Exit codes follow the CLI contract: `0` verified · `1` invalid /
untrusted / missing · `3` unverifiable (the required depth could not
be attempted) · `2` bad input.

## Policy integration

Attestations listed under `trust.attestations` are verified during
`analyze` and fed to the `required-provenance` policy as
`ProvenanceInput[]` — the policy's pass/fail/indeterminate decision
consumes the same statuses and depths shown here.
