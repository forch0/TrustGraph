import type { AnalysisReport, FindingSeverity, FindingStatus } from "@trustgraph/core";

const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low", "info"];
const STATUSES: FindingStatus[] = ["confirmed", "potential", "unknown", "suppressed"];

/** Human-readable report rendering (stdout when --format terminal). */
export function renderTerminal(report: AnalysisReport): string {
  const lines: string[] = [];
  const m = report.meta;

  lines.push(`TrustGraph ${m.toolVersion} — ruleset ${m.rulesetVersion}`);
  lines.push(`Analyzed: ${m.analyzedAt}`);
  lines.push("");

  const direct = report.components.filter((c) => c.direct && c.packageType !== "project").length;
  const transitive = report.components.length - direct - 1; // minus root
  lines.push(
    `Components: ${report.components.length} (${direct} direct, ${Math.max(transitive, 0)} transitive) · Edges: ${report.edges.length}`,
  );

  if (report.coverage.length > 0) {
    lines.push("Coverage:");
    for (const c of report.coverage) {
      const detail =
        c.status === "ok" || c.status === "partial" || c.status === "stale"
          ? `${c.checked}/${c.attempted} checked`
          : (c.error ?? "not queried");
      lines.push(`  ${c.source}: ${c.status} — ${detail}`);
    }
  }

  if (report.findings.length > 0) {
    const bySev = SEVERITIES.map(
      (s) => `${s}:${report.findings.filter((f) => f.severity === s).length}`,
    )
      .filter((x) => !x.endsWith(":0"))
      .join(" ");
    const byStatus = STATUSES.map(
      (s) => `${s}:${report.findings.filter((f) => f.status === s).length}`,
    )
      .filter((x) => !x.endsWith(":0"))
      .join(" ");
    lines.push("");
    lines.push(`Findings: ${report.findings.length} (${bySev}) [${byStatus}]`);
    for (const f of report.findings.slice(0, 20)) {
      lines.push(`  [${f.severity}/${f.status}] ${f.title}`);
      for (const a of f.actions ?? []) {
        lines.push(
          `    fix: ${a.kind} ${a.componentId}${a.targetVersion ? ` (needs >= ${a.targetVersion})` : ""}`,
        );
      }
    }
    if (report.findings.length > 20) {
      lines.push(`  … ${report.findings.length - 20} more (see --format json)`);
    }
  }

  if (report.policyResults.length > 0) {
    lines.push("");
    lines.push("Policies:");
    for (const p of report.policyResults) {
      lines.push(`  ${p.status.toUpperCase().padEnd(13)} ${p.policyId} — ${p.message}`);
    }
  }

  const errors = report.diagnostics.filter((d) => d.severity === "error").length;
  const warnings = report.diagnostics.filter((d) => d.severity === "warning").length;
  if (report.diagnostics.length > 0) {
    lines.push("");
    lines.push(
      `Diagnostics: ${errors} error(s), ${warnings} warning(s), ${report.diagnostics.length - errors - warnings} info`,
    );
  }
  return `${lines.join("\n")}\n`;
}
