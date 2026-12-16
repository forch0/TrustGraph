import type { Diagnostic } from "@trustgraph/core";

/**
 * How far verification actually ran — always stated, never implied.
 * `structure`  : envelope + statement parsed and schema-valid.
 * `signature`  : a configured signature check passed cryptographically.
 * `trusted-identity` : signature passed AND the signer identity +
 *   extracted claims match the trust policy.
 */
export type VerificationDepth = "structure" | "signature" | "trusted-identity";

export type VerificationStatus =
  | "verified" // meets the policy's required depth
  | "invalid" // cryptographic signature failed — hard failure
  | "untrusted" // valid signature/structure but outside trust policy
  | "missing" // no attestation was supplied
  | "unverifiable"; // could not complete the required depth

export interface ProvenanceClaims {
  builderId?: string;
  sourceRepo?: string;
  sourceDigest?: string;
  buildType?: string;
  startedOn?: string;
  finishedOn?: string;
}

export interface ProvenanceVerification {
  subjectDigest?: string;
  subjectName?: string;
  status: VerificationStatus;
  /**
   * The deepest level verification completed successfully. Absent when
   * nothing passed (e.g. unparseable input) — stated, never implied.
   */
  depth?: VerificationDepth;
  /** The policy's required depth (when a policy was supplied). */
  requiredDepth?: VerificationDepth;
  claims?: ProvenanceClaims;
  trustPolicyId?: string;
  diagnostics: Diagnostic[];
}

/** Raw attestation input — injected file content, never fetched. */
export interface RawAttestation {
  filePath: string;
  content: string;
  sha256: string;
}

/** A signer the policy is willing to trust. */
export interface TrustedSigner {
  /** PEM public key for DSSE signature verification. */
  publicKeyPem?: string;
  /** Expected keyid in the DSSE signature entry, if pinned. */
  keyId?: string;
  /** Allowed OIDC issuer pattern (keyless), for plugin verifiers. */
  issuer?: string;
  /** Allowed certificate subject pattern (keyless). */
  subject?: string;
}

export interface TrustPolicy {
  id?: string;
  requiredDepth: VerificationDepth;
  /** Allowed builder ids — substring match. */
  builderIds?: string[];
  /** Expected source repository URI — substring match. */
  sourceRepo?: string;
  signers?: TrustedSigner[];
}

/**
 * Seam for real sigstore/keyless verification: a plugin receives the
 * parsed DSSE envelope and returns the verified signer identity.
 * TrustGraph ships the structural/keyed path; Fulcio/Rekor requires
 * network trust roots and belongs behind this interface.
 */
export interface VerifierPlugin {
  id: string;
  verifySignature(
    envelope: ParsedDsse,
    policy: TrustPolicy,
  ): Promise<{ ok: boolean; identity?: { issuer?: string; subject?: string }; error?: string }>;
}

export interface ParsedDsse {
  payloadType: string;
  payload: string; // decoded (UTF-8 JSON)
  signatures: Array<{ keyid?: string; sig: string }>;
}
