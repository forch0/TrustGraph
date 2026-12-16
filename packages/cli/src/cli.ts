#!/usr/bin/env node
import { createHash } from "node:crypto";
import { parseArgs } from "node:util";
import type { AnalysisReport, Component } from "@trustgraph/core";
import { NodeFileReader, cycloneDxJsonAdapter, spdxJsonAdapter } from "@trustgraph/parsers";
import { diffReports, reportToJson } from "@trustgraph/policy";
import { verifyAttestation } from "@trustgraph/provenance";
import {
  type CommandResult,
  TOOL_VERSION,
  type TrustGraphConfig,
  runAnalysis,
} from "./commands.js";
import { renderMarkdown } from "./markdown.js";
import { renderTerminal } from "./terminal.js";

const USAGE = `TrustGraph — software supply-chain intelligence

Usage: trustgraph <command> [options]

Commands:
  analyze                     Full analysis: inventory, graph, advisories, policies
  explain <component>         How a component entered the graph, evidence, fix lever
  sbom inspect <file>         Inspect a CycloneDX/SPDX SBOM file
  graph paths <component>     Show dependency paths to a component
  policy check                Run policies and report outcomes
  diff --baseline <file>      Diff current analysis against a baseline report
  provenance verify <file>    Verify a SLSA/in-toto attestation (DSSE or bare statement)

Options:
  --format json|terminal|md   Output format (default: terminal)
  --config <file>             Config file (default: trustgraph.config.json)
  --source <name>             Enable an advisory source (e.g. osv); repeatable
  --offline                   No network access, even if sources configured
  --help, -h                  Show help
  --version, -v               Show version

Exit codes: 0 pass · 1 blocking policy failed · 2 invalid input/config · 3 required operation failed
`;

function parse(
  argv: string[],
): { positionals: string[]; values: Record<string, unknown> } | string {
  try {
    const { positionals, values } = parseArgs({
      args: argv,
      options: {
        format: { type: "string", default: "terminal" },
        config: { type: "string" },
        source: { type: "string", multiple: true },
        baseline: { type: "string" },
        offline: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
      allowPositionals: true,
    });
    return { positionals, values: values as Record<string, unknown> };
  } catch (err) {
    return (err as Error).message;
  }
}

async function loadConfig(
  path: string | undefined,
  reader: NodeFileReader,
): Promise<TrustGraphConfig> {
  const configPath = path ?? "trustgraph.config.json";
  if (!(await reader.exists(configPath))) return {};
  const raw = await reader.readFile(configPath).catch((err: Error) => {
    throw new Error(`Cannot read config file ${configPath}: ${err.message}`);
  });
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Malformed config ${configPath}: ${(err as Error).message}`);
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error(`Config ${configPath} must be a JSON object`);
  }
  const cfg = doc as TrustGraphConfig;
  if (cfg.sources !== undefined && typeof cfg.sources !== "object") {
    throw new Error(`Config ${configPath}: "sources" must be an object`);
  }
  if (cfg.blocking !== undefined && !Array.isArray(cfg.blocking)) {
    throw new Error(`Config ${configPath}: "blocking" must be an array of policy ids`);
  }
  return cfg;
}

/**
 * Command dispatch — returns CommandResult instead of touching
 * process.stdout/exit, keeping every command unit-testable.
 */
export async function main(
  argv: string[],
  env: { cwd: string; fetchFn?: typeof fetch } = { cwd: process.cwd() },
): Promise<CommandResult> {
  const parsed = parse(argv);
  if (typeof parsed === "string") {
    return { code: 2, out: "", err: `Invalid arguments: ${parsed}\n\n${USAGE}` };
  }
  if (parsed.values.version === true) {
    return { code: 0, out: `trustgraph ${TOOL_VERSION}\n`, err: "" };
  }
  if (parsed.values.help === true || parsed.positionals.length === 0) {
    return { code: 0, out: USAGE, err: "" };
  }

  const [cmd, ...rest] = parsed.positionals;
  const reader = new NodeFileReader({ projectRoot: env.cwd });
  const format =
    parsed.values.format === "json"
      ? "json"
      : parsed.values.format === "md" || parsed.values.format === "markdown"
        ? "md"
        : "terminal";

  let config: TrustGraphConfig;
  try {
    config = await loadConfig(
      typeof parsed.values.config === "string" ? parsed.values.config : undefined,
      reader,
    );
  } catch (err) {
    return { code: 2, out: "", err: `${(err as Error).message}\n` };
  }
  const cliSources = Array.isArray(parsed.values.source)
    ? parsed.values.source.filter((s): s is string => typeof s === "string")
    : [];
  if (cliSources.length > 0) {
    config = {
      ...config,
      sources: { advisories: [...(config.sources?.advisories ?? []), ...cliSources] },
    };
  }

  const analyze = () =>
    runAnalysis({
      projectRoot: env.cwd,
      offline: parsed.values.offline === true,
      config,
      ...(env.fetchFn !== undefined ? { fetchFn: env.fetchFn } : {}),
    });

  try {
    switch (cmd) {
      case "analyze": {
        const { report, exitCode } = await analyze();
        const out =
          format === "json"
            ? `${reportToJson(report)}\n`
            : format === "md"
              ? renderMarkdown(report)
              : renderTerminal(report);
        return { code: exitCode, out, err: stderrDiagnostics(report) };
      }
      case "policy": {
        if (rest[0] !== "check") return usage2("policy check");
        const { report, exitCode } = await analyze();
        const out =
          format === "json"
            ? `${JSON.stringify(report.policyResults, null, 2)}\n`
            : `${report.policyResults.map((p) => `${p.status.toUpperCase()} ${p.policyId} — ${p.message}`).join("\n")}\n`;
        return { code: exitCode, out, err: stderrDiagnostics(report) };
      }
      case "explain": {
        const target = rest[0];
        if (target === undefined) return usage2("explain <component>");
        const { report } = await analyze();
        return explainCmd(report, target);
      }
      case "graph": {
        const target = rest[1];
        if (rest[0] !== "paths" || target === undefined) {
          return usage2("graph paths <component>");
        }
        const { report } = await analyze();
        return graphPathsCmd(report, target);
      }
      case "sbom": {
        const file = rest[1];
        if (rest[0] !== "inspect" || file === undefined) return usage2("sbom inspect <file>");
        return await sbomInspectCmd(reader, file);
      }
      case "diff": {
        if (typeof parsed.values.baseline !== "string") return usage2("diff --baseline <file>");
        const { report, exitCode } = await analyze();
        return await diffCmd(reader, parsed.values.baseline, report, exitCode);
      }
      case "provenance": {
        const file = rest[1];
        if (rest[0] !== "verify" || file === undefined) {
          return usage2("provenance verify <file>");
        }
        return await provenanceVerifyCmd(reader, file, config);
      }
      default:
        return { code: 2, out: "", err: `Unknown command: ${cmd}\n\n${USAGE}` };
    }
  } catch (err) {
    return { code: 3, out: "", err: `Analysis failed: ${(err as Error).message}\n` };
  }
}

function stderrDiagnostics(report: AnalysisReport): string {
  const msgs = report.diagnostics.map((d) => `[${d.severity}] ${d.code}: ${d.message}`);
  return msgs.length > 0 ? `${msgs.join("\n")}\n` : "";
}

function usage2(usage: string): CommandResult {
  return { code: 2, out: "", err: `Usage: trustgraph ${usage}\n` };
}

function findComponent(report: AnalysisReport, query: string): Component | undefined {
  return (
    report.components.find((c) => c.id === query || c.purl === query) ??
    report.components.find((c) => c.name === query || c.id.includes(query))
  );
}

function explainCmd(report: AnalysisReport, query: string): CommandResult {
  const c = findComponent(report, query);
  if (!c) {
    const suggestions = report.components
      .filter((x) => x.name.includes(query) || x.id.includes(query))
      .map((x) => x.id)
      .slice(0, 5);
    return {
      code: 2,
      out: "",
      err: `Component not found: ${query}${suggestions.length > 0 ? `\nDid you mean: ${suggestions.join(", ")}` : ""}\n`,
    };
  }

  const lines: string[] = [];
  lines.push(`${c.name}${c.version !== undefined ? `@${c.version}` : ""} (${c.id})`);
  lines.push(`  direct: ${c.direct}`);
  for (const e of c.evidence) {
    lines.push(`  evidence: ${e.kind} (${e.confidence}) from ${e.source} observed ${e.observedAt}`);
  }
  const incoming = report.edges.filter((e) => e.to === c.id && e.relationship === "depends-on");
  for (const e of incoming) {
    lines.push(`  required by: ${e.from}`);
  }
  for (const f of report.findings.filter((f) => f.componentIds.includes(c.id))) {
    lines.push(`  finding: [${f.severity}/${f.status}] ${f.title}`);
    for (const a of f.actions ?? []) {
      lines.push(
        `    fix: ${a.kind} ${a.componentId}${a.targetVersion !== undefined ? ` (needs >= ${a.targetVersion})` : ""}`,
      );
    }
  }
  return { code: 0, out: `${lines.join("\n")}\n`, err: "" };
}

function graphPathsCmd(report: AnalysisReport, query: string): CommandResult {
  const c = findComponent(report, query);
  if (!c) return { code: 2, out: "", err: `Component not found: ${query}\n` };
  const incoming = new Map<string, string[]>();
  for (const e of report.edges) {
    if (e.relationship !== "depends-on") continue;
    const list = incoming.get(e.to) ?? [];
    list.push(e.from);
    incoming.set(e.to, list);
  }
  const paths: string[] = [];
  const walk = (node: string, suffix: string[], depth: number): void => {
    if (depth > 25 || paths.length >= 50) return;
    const parents = (incoming.get(node) ?? []).sort();
    if (parents.length === 0) {
      paths.push(`  ${[...suffix, node].reverse().join(" -> ")}`);
      return;
    }
    for (const p of parents) {
      if (suffix.includes(p)) continue;
      walk(p, [...suffix, node], depth + 1);
    }
  };
  walk(c.id, [], 0);
  return {
    code: 0,
    out: `paths to ${c.id}:\n${paths.length > 0 ? paths.join("\n") : "  (no incoming dependency paths)"}\n`,
    err: "",
  };
}

async function sbomInspectCmd(reader: NodeFileReader, file: string): Promise<CommandResult> {
  let content: string;
  try {
    content = await reader.readFile(file);
  } catch (err) {
    return { code: 2, out: "", err: `${(err as Error).message}\n` };
  }
  const sha256 = createHash("sha256").update(content).digest("hex");
  const adapter = [cycloneDxJsonAdapter, spdxJsonAdapter].find((a) =>
    a.detects(file, content.slice(0, 4096)),
  );
  if (!adapter) {
    return { code: 2, out: "", err: `Unrecognised SBOM format in ${file}\n` };
  }
  const result = adapter.parse({ filePath: file, content, sha256 });
  const lines = [
    `SBOM: ${file} (sha256:${sha256.slice(0, 16)}…)`,
    `Format: ${adapter.id}`,
    `Components: ${result.components.length} · Edges: ${result.edges.length}`,
    `Diagnostics: ${result.diagnostics.length}`,
    ...result.diagnostics.map((d) => `  [${d.severity}] ${d.code}: ${d.message}`),
  ];
  return { code: 0, out: `${lines.join("\n")}\n`, err: "" };
}

async function diffCmd(
  reader: NodeFileReader,
  baselinePath: string,
  report: AnalysisReport,
  analyzeExit: 0 | 1 | 3,
): Promise<CommandResult> {
  let baseline: AnalysisReport;
  try {
    baseline = JSON.parse(await reader.readFile(baselinePath)) as AnalysisReport;
  } catch (err) {
    return {
      code: 2,
      out: "",
      err: `Cannot read baseline ${baselinePath}: ${(err as Error).message}\n`,
    };
  }
  const diff = diffReports(baseline, report);
  const lines = [
    `Baseline diff vs ${baselinePath}:`,
    `  added components: ${diff.addedComponents.length}`,
    `  removed components: ${diff.removedComponents.length}`,
    `  new findings: ${diff.newFindings.length}`,
    `  resolved findings: ${diff.resolvedFindings.length}`,
    `  coverage changes: ${diff.coverageChanges.length}`,
    ...diff.newFindings.slice(0, 10).map((id) => `    NEW ${id}`),
  ];
  return {
    code: diff.newFindings.length > 0 ? 1 : analyzeExit,
    out: `${lines.join("\n")}\n`,
    err: "",
  };
}

async function provenanceVerifyCmd(
  reader: NodeFileReader,
  file: string,
  config: TrustGraphConfig,
): Promise<CommandResult> {
  let content: string;
  try {
    content = await reader.readFile(file);
  } catch (err) {
    return { code: 2, out: "", err: `${(err as Error).message}\n` };
  }
  const sha256 = createHash("sha256").update(content).digest("hex");
  const result = await verifyAttestation(
    { filePath: file, content, sha256 },
    { ...(config.trust !== undefined ? { policy: config.trust } : {}) },
  );

  const lines = [
    `Attestation: ${file}`,
    `Status: ${result.status} · depth reached: ${result.depth ?? "none"}${result.requiredDepth !== undefined ? ` (required: ${result.requiredDepth})` : ""}`,
  ];
  if (result.subjectDigest !== undefined) lines.push(`Subject: sha256:${result.subjectDigest}`);
  if (result.claims !== undefined) {
    const c = result.claims;
    if (c.builderId !== undefined) lines.push(`Builder: ${c.builderId}`);
    if (c.sourceRepo !== undefined)
      lines.push(
        `Source: ${c.sourceRepo}${c.sourceDigest !== undefined ? ` @ ${c.sourceDigest}` : ""}`,
      );
    if (c.buildType !== undefined) lines.push(`Build type: ${c.buildType}`);
  }
  const err = result.diagnostics.map((d) => `[${d.severity}] ${d.code}: ${d.message}`).join("\n");

  const code =
    result.status === "verified"
      ? 0
      : result.status === "invalid" || result.status === "untrusted"
        ? 1
        : result.status === "unverifiable"
          ? 3
          : 1;
  return { code, out: `${lines.join("\n")}\n`, err: err.length > 0 ? `${err}\n` : "" };
}

// Process entry point (skipped under test).
if (process.argv[1]?.endsWith("cli.js")) {
  main(process.argv.slice(2)).then((r) => {
    if (r.out) process.stdout.write(r.out);
    if (r.err) process.stderr.write(r.err);
    process.exit(r.code);
  });
}
