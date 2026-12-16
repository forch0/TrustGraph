import type { EvidenceReference, Finding, FindingSeverity } from "@trustgraph/core";
import type { Advisory, AdvisoryMatch } from "./types.js";

const SEVERITY_LABELS: Record<string, FindingSeverity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MODERATE: "medium",
  MEDIUM: "medium",
  LOW: "low",
};

/**
 * Map advisory matches to findings + evidence. Severity uses the
 * source's own label when recognised; otherwise "info" — we never
 * invent a score we weren't given. Status mirrors match state:
 * "affected" → confirmed, "unknown" → unknown.
 */
export function matchesToFindings(matches: AdvisoryMatch[]): {
  findings: Finding[];
  evidence: EvidenceReference[];
} {
  const findings: Finding[] = [];
  const evidence = new Map<string, EvidenceReference>();

  for (const match of matches) {
    const advisory = match.advisory;
    const evidenceId = `ev-advisory-${advisory.source}-${advisory.sourceId}`;
    if (!evidence.has(evidenceId)) {
      evidence.set(evidenceId, {
        id: evidenceId,
        kind: "advisory",
        source: advisory.source,
        observedAt: advisory.retrievedAt,
        confidence: "reported",
        ...(advisory.stale === true ? { details: { stale: true } } : {}),
      });
    }

    const aliases = advisory.aliases.length > 0 ? ` (${advisory.aliases.join(", ")})` : "";
    findings.push({
      id: `finding-${advisory.source}-${advisory.sourceId}-${match.componentId}`,
      ruleId: "advisory-match",
      title: `${advisory.sourceId}: ${advisory.summary}${aliases}`,
      description:
        advisory.details ??
        `${componentRef(match.componentId)} matches advisory ${advisory.sourceId}${aliases}.`,
      severity: severityOf(advisory),
      status: match.state === "affected" ? "confirmed" : "unknown",
      componentIds: [match.componentId],
      evidenceIds: [evidenceId],
    });
  }

  return { findings, evidence: [...evidence.values()] };
}

function severityOf(advisory: Advisory): FindingSeverity {
  if (advisory.severityLabel !== undefined) {
    const mapped = SEVERITY_LABELS[advisory.severityLabel.toUpperCase()];
    if (mapped !== undefined) return mapped;
  }
  return "info";
}

function componentRef(id: string): string {
  return id;
}
