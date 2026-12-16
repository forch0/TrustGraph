import { type KeyObject, createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { Diagnostic } from "@trustgraph/core";
import type { ParsedDsse } from "./types.js";

/** DSSE pre-auth encoding: signature input per the DSSE spec. */
export function pae(payloadType: string, payload: string): Buffer {
  const p = Buffer.from(payload, "utf8");
  const t = Buffer.from(payloadType, "utf8");
  return Buffer.concat([Buffer.from(`DSSEv1 ${t.length} `), t, Buffer.from(` ${p.length} `), p]);
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

/** Sniff whether content is a DSSE envelope (vs a bare in-toto statement). */
export function isDsseEnvelope(json: string): boolean {
  try {
    const doc = asRecord(JSON.parse(json));
    return (
      typeof doc?.payloadType === "string" &&
      typeof doc?.payload === "string" &&
      Array.isArray(doc?.signatures)
    );
  } catch {
    return false;
  }
}

export function parseDsse(
  json: string,
  filePath: string,
): { envelope?: ParsedDsse; diagnostics: Diagnostic[] } {
  const diagnostics: Diagnostic[] = [];
  const doc = asRecord(JSON.parse(json));
  const payloadType = doc?.payloadType;
  const payloadB64 = doc?.payload;
  const signatures = doc?.signatures;

  if (
    typeof payloadType !== "string" ||
    typeof payloadB64 !== "string" ||
    !Array.isArray(signatures)
  ) {
    diagnostics.push({
      code: "TG-PROV-006",
      severity: "error",
      message: `${filePath} is not a DSSE envelope (payloadType/payload/signatures required)`,
      sourceFile: filePath,
    });
    return { diagnostics };
  }

  let payload: string;
  try {
    payload = Buffer.from(payloadB64, "base64").toString("utf8");
    JSON.parse(payload); // the payload must itself be valid JSON
  } catch {
    diagnostics.push({
      code: "TG-PROV-006",
      severity: "error",
      message: `${filePath}: DSSE payload is not valid base64-encoded JSON`,
      sourceFile: filePath,
    });
    return { diagnostics };
  }

  const sigs: ParsedDsse["signatures"] = [];
  for (const s of signatures) {
    const rec = asRecord(s);
    if (typeof rec?.sig === "string") {
      sigs.push({
        sig: rec.sig,
        ...(typeof rec.keyid === "string" ? { keyid: rec.keyid } : {}),
      });
    }
  }
  if (sigs.length === 0) {
    diagnostics.push({
      code: "TG-PROV-006",
      severity: "error",
      message: `${filePath}: DSSE envelope has no usable signatures`,
      sourceFile: filePath,
    });
    return { diagnostics };
  }

  return { envelope: { payloadType, payload, signatures: sigs }, diagnostics };
}

export type SignatureOutcome = "verified" | "invalid" | "unverifiable";

/**
 * Verify a DSSE signature over the PAE bytes with node:crypto —
 * delegated cryptography, zero hand-rolled verification. Tries each
 * configured signer key against each signature entry.
 */
export function verifyDsseSignature(
  envelope: ParsedDsse,
  publicKeyPems: string[],
): { outcome: SignatureOutcome; signerKeyPem?: string; error?: string } {
  const body = pae(envelope.payloadType, envelope.payload);
  let lastError: string | undefined;

  for (const pem of publicKeyPems) {
    let key: KeyObject;
    try {
      key = createPublicKey(pem);
    } catch (err) {
      lastError = `unusable public key: ${(err as Error).message}`;
      continue;
    }
    for (const sigEntry of envelope.signatures) {
      const sig = Buffer.from(sigEntry.sig, "base64");
      // null algorithm lets node pick from key type + digest inference:
      // ECDSA keys need an explicit digest — try the common pairings.
      for (const algo of ["sha256", "sha384", "sha512"] as const) {
        try {
          if (cryptoVerify(algo, body, key, sig)) {
            return { outcome: "verified", signerKeyPem: pem };
          }
        } catch (err) {
          lastError = (err as Error).message;
        }
      }
    }
  }
  if (publicKeyPems.length === 0) {
    return { outcome: "unverifiable", error: "no public keys configured" };
  }
  return { outcome: "invalid", ...(lastError !== undefined ? { error: lastError } : {}) };
}
