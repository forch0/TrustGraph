import type { AnalysisReport } from "@trustgraph/core";

/**
 * GitHub-flavoured markdown report — meant for CI step summaries and
 * PR comments. Tables stay narrow so they render inside issue bodies.
 */
export function renderMarkdown(report: AnalysisReport): string {
  const m = report.meta;
  const direct = report.components.filter((c) => c.direct && c.packageType !== "project").length;
  const lines: string[] = [
    `## TrustGraph ${m.toolVersion}`,
    "",
    `Analyzed **${m.analyzedAt}** · ruleset \`${m.rulesetVersion}\` · ${report.components.length} components (${direct} direct) · ${report.edges.length} edges`,
    "",
  ];

  if (report.coverage.length > 0) {
    lines.push(
      "### Intelligence coverage",
      "",
      "| Source | Status | Checked |",
      "| --- | --- | --- |",
    );
    for (const c of report.coverage) {
      lines.push(
        `| ${c.source} | ${c.status} | ${c.checked}/${c.attempted}${c.error ? ` — ${c.error}` : ""} |`,
      );
    }
    lines.push("");
  }

  if (report.findings.length > 0) {
    lines.push(
      "### Findings",
      "",
      "| Severity | Status | Finding | Remediation |",
      "| --- | --- | --- | --- |",
    );
    for (const f of report.findings) {
      const fix = (f.actions ?? [])
        .map(
          (a) =>
            `${a.kind} \`${a.componentId}\`${a.targetVersion !== undefined ? ` ≥ ${a.targetVersion}` : ""}`,
        )
        .join("<br>");
      lines.push(`| ${f.severity} | ${f.status} | ${f.title} | ${fix || "—"} |`);
    }
    lines.push("");
  }

  if (report.policyResults.length > 0) {
    lines.push("### Policies", "", "| Status | Policy | Detail |", "| --- | --- | --- |");
    for (const p of report.policyResults) {
      lines.push(`| ${p.status} | \`${p.policyId}\` | ${p.message} |`);
    }
    lines.push("");
  }

  const errors = report.diagnostics.filter((d) => d.severity === "error").length;
  const warnings = report.diagnostics.filter((d) => d.severity === "warning").length;
  if (report.diagnostics.length > 0) {
    lines.push(
      `<sub>${report.diagnostics.length} diagnostics (${errors} errors, ${warnings} warnings) — see JSON report for detail</sub>`,
    );
  }
  return `${lines.join("\n")}\n`;
}
