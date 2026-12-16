import type { Finding, FindingSeverity, SourceCoverage } from "@trustgraph/core";
import type { Policy, PolicyContext, PolicyOutcome } from "./types.js";

const SEVERITY_ORDER: FindingSeverity[] = ["info", "low", "medium", "high", "critical"];

function severityRank(s: FindingSeverity): number {
  return SEVERITY_ORDER.indexOf(s);
}

function cfg<T>(ctx: PolicyContext, key: string, fallback: T): T {
  const v = ctx.config[key];
  return v === undefined ? fallback : (v as T);
}

/**
 * Fail when confirmed advisory findings meet or exceed a configured
 * severity. Indeterminate when vulnerability intelligence was
 * unavailable or degraded — absence of data is not a pass.
 */
export const vulnSeverityThreshold: Policy = {
  id: "vuln-severity-threshold",
  title: "Vulnerability severity threshold",
  description: "Fail on confirmed advisory matches at or above the configured severity.",
  evaluate(ctx) {
    const threshold = cfg(ctx, "severity", "high") as FindingSeverity;
    const advisoryCoverage = ctx.coverage.find((c) => c.status !== "disabled");
    if (!advisoryCoverage) {
      return indeterminate(this.id, "no advisory source configured; vulnerability status unknown");
    }
    if (advisoryCoverage.status === "failed") {
      return indeterminate(
        this.id,
        `advisory source "${advisoryCoverage.source}" failed: ${advisoryCoverage.error ?? "unknown error"}`,
      );
    }
    const offenders = ctx.findings.filter(
      (f) =>
        f.ruleId === "advisory-match" &&
        f.status === "confirmed" &&
        severityRank(f.severity) >= severityRank(threshold),
    );
    if (advisoryCoverage.status === "partial" || advisoryCoverage.status === "stale") {
      return indeterminate(
        this.id,
        `advisory source "${advisoryCoverage.source}" is ${advisoryCoverage.status} (${advisoryCoverage.checked}/${advisoryCoverage.attempted} components checked); cannot conclude`,
        offenders.map((f) => f.id),
      );
    }
    if (offenders.length === 0) {
      return {
        policyId: this.id,
        status: "pass",
        message: `no confirmed advisories ≥ ${threshold} across ${advisoryCoverage.checked} checked components`,
        findingIds: [],
      };
    }
    return {
      policyId: this.id,
      status: "fail",
      message: `${offenders.length} confirmed advisor${offenders.length === 1 ? "y" : "ies"} ≥ ${threshold}`,
      findingIds: offenders.map((f) => f.id),
    };
  },
};

/**
 * Disallowed licence identifiers, matched against licence evidence
 * recorded by input adapters. No licence evidence → indeterminate,
 * not pass.
 */
export const disallowedLicenses: Policy = {
  id: "disallowed-licenses",
  title: "Disallowed licences",
  description: "Fail when components carry a configured disallowed licence identifier.",
  evaluate(ctx) {
    const disallowed = new Set(cfg<string[]>(ctx, "licenses", []).map((s) => s.toLowerCase()));
    if (disallowed.size === 0) {
      return indeterminate(this.id, "no disallowed licences configured");
    }
    const offenders: string[] = [];
    const findings: Finding[] = [];
    let sawEvidence = false;

    for (const c of ctx.components) {
      const licenses = c.evidence
        .flatMap((e) => extractLicenseIds(e.details?.licenses))
        .map((s) => s.toLowerCase());
      if (licenses.length > 0) sawEvidence = true;
      const hit = licenses.find((l) => disallowed.has(l));
      if (hit) {
        offenders.push(c.id);
        findings.push({
          id: `finding-license-${c.id}`,
          ruleId: this.id,
          title: `Disallowed licence "${hit}" on ${c.name}${c.version ? `@${c.version}` : ""}`,
          description: `${c.id} declares licence "${hit}", which is on the disallowed list.`,
          severity: "high",
          status: "confirmed",
          componentIds: [c.id],
          evidenceIds: c.evidence.map((e) => e.id),
        });
      }
    }

    if (offenders.length > 0) {
      return {
        policyId: this.id,
        status: "fail",
        message: `${offenders.length} component(s) carry a disallowed licence`,
        findingIds: offenders.map((id) => `finding-license-${id}`),
        findings,
      };
    }
    if (!sawEvidence) {
      return indeterminate(this.id, "no licence evidence in inputs; cannot evaluate");
    }
    return {
      policyId: this.id,
      status: "pass",
      message: "no disallowed licences found",
      findingIds: [],
    };
  },
};

function extractLicenseIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry === "string") out.push(entry);
    else if (entry !== null && typeof entry === "object") {
      const lic = (entry as Record<string, unknown>).license;
      if (lic !== null && typeof lic === "object") {
        const id = (lic as Record<string, unknown>).id ?? (lic as Record<string, unknown>).name;
        if (typeof id === "string") out.push(id);
      } else if (typeof lic === "string") out.push(lic);
      const expr = (entry as Record<string, unknown>).expression;
      if (typeof expr === "string") out.push(expr);
    }
  }
  return out;
}

/**
 * Components missing required metadata fields (default: version).
 * Missing fields are findings, never silently defaulted.
 */
export const missingMetadata: Policy = {
  id: "missing-metadata",
  title: "Required component metadata",
  description: "Fail when components lack configured metadata fields.",
  evaluate(ctx) {
    const required = cfg<string[]>(ctx, "fields", ["version"]);
    const findings: Finding[] = [];
    for (const c of ctx.components) {
      if (c.packageType === "project") continue;
      const missing = required.filter((f) => Reflect.get(c, f) === undefined);
      if (missing.length > 0) {
        findings.push({
          id: `finding-metadata-${c.id}`,
          ruleId: this.id,
          title: `Missing metadata on ${c.name}: ${missing.join(", ")}`,
          description: `${c.id} lacks ${missing.join(", ")}; the field stays unset rather than inferred.`,
          severity: "low",
          status: "confirmed",
          componentIds: [c.id],
          evidenceIds: c.evidence.map((e) => e.id),
        });
      }
    }
    if (findings.length === 0) {
      return {
        policyId: this.id,
        status: "pass",
        message: `all components have ${required.join(", ")}`,
        findingIds: [],
      };
    }
    return {
      policyId: this.id,
      status: "fail",
      message: `${findings.length} component(s) missing required metadata`,
      findingIds: findings.map((f) => f.id),
      findings,
    };
  },
};

/**
 * Selected artifacts must carry verified provenance at the required
 * depth. Matches are exact component ids or purl substrings per config.
 */
export const requiredProvenance: Policy = {
  id: "required-provenance",
  title: "Required provenance",
  description: "Fail when configured artifact patterns lack verified provenance.",
  evaluate(ctx) {
    const patterns = cfg<string[]>(ctx, "artifacts", []);
    if (patterns.length === 0) {
      return indeterminate(this.id, "no artifact patterns configured");
    }
    const requiredDepth = cfg<string>(ctx, "depth", "trusted-identity");
    const prov = ctx.provenance ?? [];
    const findings: Finding[] = [];

    const matched = ctx.components.filter((c) =>
      patterns.some((p) => c.id.includes(p) || (c.purl ?? "").includes(p)),
    );
    if (matched.length === 0) {
      return {
        policyId: this.id,
        status: "pass",
        message: "no artifacts match the configured patterns",
        findingIds: [],
      };
    }
    for (const c of matched) {
      const pv = prov.find((p) => p.subjectComponentId === c.id);
      const ok = pv?.status === "verified" && depthOk(pv.depth, requiredDepth);
      if (!ok) {
        findings.push({
          id: `finding-provenance-${c.id}`,
          ruleId: this.id,
          title: `Provenance not verified for ${c.name} (status: ${pv?.status ?? "missing"})`,
          description: `${c.id} is required to have provenance at depth "${requiredDepth}"; observed status is "${pv?.status ?? "missing"}"${pv?.depth ? ` at depth "${pv.depth}"` : ""}.`,
          severity: "high",
          status: pv?.status === "invalid" ? "confirmed" : "unknown",
          componentIds: [c.id],
          evidenceIds: c.evidence.map((e) => e.id),
        });
      }
    }
    if (findings.length > 0) {
      return {
        policyId: this.id,
        status: "fail",
        message: `${findings.length}/${matched.length} matching artifacts lack required provenance`,
        findingIds: findings.map((f) => f.id),
        findings,
      };
    }
    return {
      policyId: this.id,
      status: "pass",
      message: `${matched.length} artifact(s) verified at depth "${requiredDepth}"`,
      findingIds: [],
    };
  },
};

function depthOk(actual: string | undefined, required: string): boolean {
  const order = ["structure", "signature", "trusted-identity"];
  if (actual === undefined) return false;
  return order.indexOf(actual) >= order.indexOf(required);
}

/**
 * Degraded vulnerability intelligence (stale/partial/failed coverage)
 * makes the outcome indeterminate — optionally strict-fail via config.
 */
export const staleIntelligence: Policy = {
  id: "stale-intelligence",
  title: "Intelligence freshness",
  description: "Indeterminate (or fail in strict mode) when advisory coverage is degraded.",
  evaluate(ctx) {
    const strict = cfg(ctx, "strict", false);
    const active = ctx.coverage.filter((c) => c.status !== "disabled");
    if (active.length === 0) {
      return indeterminate(this.id, "no advisory sources configured");
    }
    const degraded = active.filter((c) => c.status !== "ok");
    if (degraded.length === 0) {
      return {
        policyId: this.id,
        status: "pass",
        message: "all advisory sources fresh and complete",
        findingIds: [],
      };
    }
    const detail = degraded
      .map((c: SourceCoverage) => `${c.source}:${c.status} (${c.checked}/${c.attempted})`)
      .join(", ");
    return {
      policyId: this.id,
      status: strict ? "fail" : "indeterminate",
      message: `degraded intelligence: ${detail}`,
      findingIds: [],
    };
  },
};

/**
 * Unresolved dependency references escalate to indeterminate or fail —
 * they mean the graph is incomplete, so conclusions are weakened.
 */
export const unresolvedReferences: Policy = {
  id: "unresolved-references",
  title: "Unresolved references",
  description: "Fail/indeterminate when the graph has unresolved dependency references.",
  evaluate(ctx) {
    const strict = cfg(ctx, "strict", false);
    const unresolved = ctx.diagnostics.filter((d) =>
      ["TG-PARSE-004", "TG-SBOM-006", "TG-GRAPH-002"].includes(d.code),
    );
    if (unresolved.length === 0) {
      return {
        policyId: this.id,
        status: "pass",
        message: "no unresolved references",
        findingIds: [],
      };
    }
    return {
      policyId: this.id,
      status: strict ? "fail" : "indeterminate",
      message: `${unresolved.length} unresolved reference(s): ${unresolved
        .slice(0, 3)
        .map((d) => d.message)
        .join("; ")}${unresolved.length > 3 ? ` (+${unresolved.length - 3} more)` : ""}`,
      findingIds: [],
    };
  },
};

function indeterminate(
  policyId: string,
  message: string,
  findingIds: string[] = [],
): PolicyOutcome {
  return { policyId, status: "indeterminate", message, findingIds };
}

export const defaultPolicies: Policy[] = [
  vulnSeverityThreshold,
  disallowedLicenses,
  missingMetadata,
  requiredProvenance,
  staleIntelligence,
  unresolvedReferences,
];
