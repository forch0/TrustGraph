import type { Diagnostic } from "@trustgraph/core";
import { isDsseEnvelope, parseDsse, verifyDsseSignature } from "./dsse.js";
import { parseStatement } from "./intoto.js";
import type {
  ProvenanceVerification,
  RawAttestation,
  TrustPolicy,
  VerificationDepth,
  VerificationStatus,
  VerifierPlugin,
} from "./types.js";

const DEPTH_ORDER: VerificationDepth[] = ["structure", "signature", "trusted-identity"];

function depthAtLeast(a: VerificationDepth, b: VerificationDepth): boolean {
  return DEPTH_ORDER.indexOf(a) >= DEPTH_ORDER.indexOf(b);
}

export interface VerifyOptions {
  policy?: TrustPolicy;
  plugins?: VerifierPlugin[];
}

/**
 * Orchestrate attestation verification with an explicit depth budget:
 *
 *   structure → signature → trusted-identity
 *
 * The result always reports the deepest level *completed*. Nothing is
 * implied: "verified at structure depth" means exactly that — no
 * cryptography ran.
 */
export async function verifyAttestation(
  attestation: RawAttestation | undefined,
  opts: VerifyOptions = {},
): Promise<ProvenanceVerification> {
  const diagnostics: Diagnostic[] = [];
  const push = (
    code: string,
    severity: Diagnostic["severity"],
    message: string,
    filePath?: string,
  ) =>
    diagnostics.push({
      code,
      severity,
      message,
      ...(filePath !== undefined ? { sourceFile: filePath } : {}),
    });
  const policy = opts.policy;
  const base: Pick<ProvenanceVerification, "status" | "diagnostics"> &
    Partial<ProvenanceVerification> = {
    diagnostics,
    status: "unverifiable",
  };
  if (policy?.id !== undefined) base.trustPolicyId = policy.id;
  if (policy !== undefined) base.requiredDepth = policy.requiredDepth;
  const required = policy?.requiredDepth ?? "structure";

  if (attestation === undefined) {
    return { ...base, status: "missing" };
  }
  const filePath = attestation.filePath;

  // Layer 1 — structure.
  const dsse = isDsseEnvelope(attestation.content)
    ? parseDsse(attestation.content, filePath)
    : undefined;
  if (dsse !== undefined && dsse.envelope === undefined) {
    diagnostics.push(...dsse.diagnostics);
    return { ...base, status: "unverifiable" };
  }
  const statementJson = dsse?.envelope?.payload ?? attestation.content;
  const { statement, diagnostics: stmtDiags } = parseStatement(statementJson, filePath);
  diagnostics.push(...stmtDiags);
  if (statement === undefined) {
    return { ...base, status: "unverifiable" };
  }

  const result: ProvenanceVerification = {
    ...(base as ProvenanceVerification),
    status: "verified",
    depth: "structure",
    subjectDigest: statement.subjectDigest,
    ...(statement.subjectName !== undefined ? { subjectName: statement.subjectName } : {}),
    claims: statement.claims,
    diagnostics,
  };

  if (required === "structure") {
    return result;
  }

  // Layer 2 — signature. Requires a DSSE envelope and a verification
  // channel: configured keys or a plugin (sigstore/keyless needs one).
  if (dsse?.envelope === undefined) {
    push(
      "TG-PROV-007",
      "error",
      "Signature depth required but the attestation is not a DSSE envelope",
      filePath,
    );
    result.status = "unverifiable";
    return result;
  }

  const keys = (policy?.signers ?? [])
    .map((s) => s.publicKeyPem)
    .filter((k): k is string => typeof k === "string");

  let signatureOk = false;
  let signerIdentity: { issuer?: string; subject?: string } | undefined;

  if (keys.length > 0) {
    const sig = verifyDsseSignature(dsse.envelope, keys);
    if (sig.outcome === "verified") {
      signatureOk = true;
    } else if (sig.outcome === "invalid") {
      push("TG-PROV-008", "error", "DSSE signature failed cryptographic verification", filePath);
      result.status = "invalid";
      return result;
    }
  } else if (opts.plugins !== undefined && opts.plugins.length > 0) {
    for (const plugin of opts.plugins) {
      try {
        const r = await plugin.verifySignature(
          dsse.envelope,
          policy ?? { requiredDepth: "signature" },
        );
        if (r.ok) {
          signatureOk = true;
          signerIdentity = r.identity;
          break;
        }
        if (r.error !== undefined) {
          push("TG-PROV-008", "error", `${plugin.id}: ${r.error}`, filePath);
        }
      } catch (err) {
        push("TG-PROV-008", "error", `${plugin.id} threw: ${(err as Error).message}`, filePath);
      }
    }
  } else {
    push(
      "TG-PROV-007",
      "error",
      "Signature depth required but no verification channel is configured (policy.signers[].publicKeyPem or a VerifierPlugin)",
      filePath,
    );
    result.status = "unverifiable";
    return result;
  }

  if (!signatureOk) {
    push("TG-PROV-008", "error", "No configured verifier accepted the DSSE signature", filePath);
    result.status = "invalid";
    return result;
  }
  result.depth = "signature";

  if (required === "signature") {
    result.status = "verified";
    return result;
  }

  // Layer 3 — trusted identity: signature must be tied to a trusted
  // signer AND the extracted claims must match the policy.
  const mismatches: string[] = [];

  if (policy?.signers !== undefined && policy.signers.length > 0) {
    const identityConstraints = policy.signers.some(
      (s) => s.issuer !== undefined || s.subject !== undefined || s.keyId !== undefined,
    );
    if (identityConstraints) {
      const matched = policy.signers.some((s) => {
        if (
          s.keyId !== undefined &&
          !dsse.envelope?.signatures.some((sig) => sig.keyid === s.keyId)
        ) {
          return false;
        }
        if (s.issuer !== undefined && !signerIdentity?.issuer?.includes(s.issuer)) return false;
        if (s.subject !== undefined && !signerIdentity?.subject?.includes(s.subject)) return false;
        // A signer entry constraining only by keyId/identity fields; a
        // key-only entry already proved the signature itself.
        return true;
      });
      if (!matched) {
        mismatches.push("signature is valid but no configured signer identity matches");
      }
    }
  }
  if (policy?.builderIds !== undefined && policy.builderIds.length > 0) {
    const bid = statement.claims.builderId;
    if (bid === undefined || !policy.builderIds.some((b) => bid.includes(b))) {
      mismatches.push(`builder id ${bid ?? "<absent>"} not in allowed list`);
    }
  }
  if (policy?.sourceRepo !== undefined) {
    const repo = statement.claims.sourceRepo;
    if (repo === undefined || !repo.includes(policy.sourceRepo)) {
      mismatches.push(`source repo ${repo ?? "<absent>"} does not match ${policy.sourceRepo}`);
    }
  }

  if (mismatches.length > 0) {
    for (const m of mismatches) push("TG-PROV-009", "error", m, filePath);
    result.status = "untrusted";
    return result;
  }

  result.depth = "trusted-identity";
  result.status = "verified";
  return result;
}
