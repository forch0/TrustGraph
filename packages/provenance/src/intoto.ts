import type { Diagnostic } from "@trustgraph/core";
import type { ProvenanceClaims } from "./types.js";

const STATEMENT_TYPES = new Set([
  "https://in-toto.io/Statement/v1",
  "https://in-toto.io/Statement/v0.1",
]);

const SLSA_V1 = "https://slsa.dev/provenance/v1";
const SLSA_V02 = "https://slsa.dev/provenance/v0.2";

export interface ParsedStatement {
  subjectName?: string;
  subjectDigest: string;
  predicateType: string;
  claims: ProvenanceClaims;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/**
 * Parse and structurally validate an in-toto Statement carrying a SLSA
 * provenance predicate (v1 or v0.2). Structural only — signatures are
 * the DSSE layer's job.
 */
export function parseStatement(
  json: string,
  filePath: string,
): { statement?: ParsedStatement; diagnostics: Diagnostic[] } {
  const diagnostics: Diagnostic[] = [];
  const push = (code: string, severity: Diagnostic["severity"], message: string) =>
    diagnostics.push({ code, severity, message, sourceFile: filePath });

  let doc: unknown;
  try {
    doc = JSON.parse(json);
  } catch (err) {
    push("TG-PROV-001", "error", `Malformed JSON in ${filePath}: ${(err as Error).message}`);
    return { diagnostics };
  }
  const stmt = asRecord(doc);
  if (!stmt) {
    push("TG-PROV-001", "error", `${filePath} is not a JSON object`);
    return { diagnostics };
  }

  const type = str(stmt._type);
  if (type === undefined || !STATEMENT_TYPES.has(type)) {
    push(
      "TG-PROV-002",
      "error",
      `Unsupported _type ${String(type)} — expected an in-toto Statement`,
    );
    return { diagnostics };
  }

  const predicateType = str(stmt.predicateType);
  if (predicateType !== SLSA_V1 && predicateType !== SLSA_V02) {
    push(
      "TG-PROV-003",
      "error",
      `Unsupported predicateType ${String(predicateType)} — expected SLSA provenance v1 or v0.2`,
    );
    return { diagnostics };
  }

  const subjects = Array.isArray(stmt.subject) ? stmt.subject : [];
  if (subjects.length === 0) {
    push("TG-PROV-004", "error", "Statement has no subject entries");
    return { diagnostics };
  }
  const subject = asRecord(subjects[0]);
  const subjectDigest = str(asRecord(subject?.digest)?.sha256);
  if (subjectDigest === undefined) {
    push("TG-PROV-004", "error", "First subject has no sha256 digest");
    return { diagnostics };
  }

  const predicate = asRecord(stmt.predicate);
  const claims = predicateType === SLSA_V1 ? claimsV1(predicate) : claimsV02(predicate);
  if (claims.builderId === undefined && claims.sourceRepo === undefined) {
    push(
      "TG-PROV-005",
      "warning",
      "Predicate carries neither a builder id nor a source repo — claims unusable for trust matching",
    );
  }

  const subjectName = str(subject?.name);
  return {
    statement: {
      subjectDigest,
      predicateType,
      claims,
      ...(subjectName !== undefined ? { subjectName } : {}),
    },
    diagnostics,
  };
}

/** SLSA Provenance v1: runDetails.builder.id, buildDefinition.externalParameters.source. */
function claimsV1(predicate: Record<string, unknown> | undefined): ProvenanceClaims {
  const buildDefinition = asRecord(predicate?.buildDefinition);
  const runDetails = asRecord(predicate?.runDetails);
  const external = asRecord(buildDefinition?.externalParameters);
  const metadata = asRecord(runDetails?.metadata);
  const claims: ProvenanceClaims = {};
  const builderId = str(asRecord(runDetails?.builder)?.id);
  if (builderId !== undefined) claims.builderId = builderId;
  const source = str(external?.source) ?? str(external?.repository);
  if (source !== undefined) claims.sourceRepo = source;
  const sourceDigest = str(asRecord(external?.digest)?.sha256) ?? str(external?.ref);
  if (sourceDigest !== undefined) claims.sourceDigest = sourceDigest;
  const buildType = str(buildDefinition?.buildType);
  if (buildType !== undefined) claims.buildType = buildType;
  const startedOn = str(metadata?.startedOn);
  if (startedOn !== undefined) claims.startedOn = startedOn;
  const finishedOn = str(metadata?.finishedOn);
  if (finishedOn !== undefined) claims.finishedOn = finishedOn;
  return claims;
}

/** SLSA Provenance v0.2: builder.id, invocation.configSource.{uri,digest}. */
function claimsV02(predicate: Record<string, unknown> | undefined): ProvenanceClaims {
  const invocation = asRecord(predicate?.invocation);
  const configSource = asRecord(invocation?.configSource);
  const metadata = asRecord(predicate?.metadata);
  const claims: ProvenanceClaims = {};
  const builderId = str(asRecord(predicate?.builder)?.id);
  if (builderId !== undefined) claims.builderId = builderId;
  const source = str(configSource?.uri);
  if (source !== undefined) claims.sourceRepo = source;
  const sourceDigest = str(asRecord(configSource?.digest)?.sha256);
  if (sourceDigest !== undefined) claims.sourceDigest = sourceDigest;
  const buildType = str(predicate?.buildType);
  if (buildType !== undefined) claims.buildType = buildType;
  const startedOn = str(metadata?.buildStartedOn);
  if (startedOn !== undefined) claims.startedOn = startedOn;
  const finishedOn = str(metadata?.buildFinishedOn);
  if (finishedOn !== undefined) claims.finishedOn = finishedOn;
  return claims;
}
