export type EvidenceKind =
  | "manifest"
  | "lockfile"
  | "sbom"
  | "advisory"
  | "provenance"
  | "registry-metadata"
  | "policy";

export type EvidenceConfidence = "verified" | "reported" | "derived" | "unknown";

/**
 * A bounded reference to evidence backing a claim. Never embed
 * unbounded source documents — carry source, timestamp, and digest.
 */
export interface EvidenceReference {
  id: string;
  kind: EvidenceKind;
  source: string;
  /** ISO-8601 timestamp of when the evidence was observed/retrieved. */
  observedAt: string;
  digest?: string;
  confidence: EvidenceConfidence;
  details?: Record<string, unknown>;
}
