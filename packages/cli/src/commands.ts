import { createHash } from "node:crypto";
import { OsvProvider, matchesToFindings } from "@trustgraph/advisories";
import type { AnalysisReport, Clock, Diagnostic } from "@trustgraph/core";
import { buildGraph } from "@trustgraph/graph";
import { NodeFileReader, collectInventory, defaultAdapters } from "@trustgraph/parsers";
import {
  type ProvenanceInput,
  RULESET_VERSION,
  attachRemediation,
  buildReport,
  defaultPolicies,
  evaluatePolicies,
} from "@trustgraph/policy";
import { type TrustPolicy, verifyAttestation } from "@trustgraph/provenance";

export const TOOL_VERSION = "0.1.0";

/** Parsed trustgraph.config.json — validated field by field. */
export interface TrustGraphConfig {
  sources?: { advisories?: string[] };
  policies?: Record<string, Record<string, unknown>>;
  /** Policy ids whose "fail" maps to exit 1 (default: all). */
  blocking?: string[];
  /** Provenance trust policy for `provenance verify`. */
  trust?: TrustPolicy & {
    /** Attestation files verified during analyze → policy input. */
    attestations?: string[];
  };
}

export interface CommandResult {
  code: 0 | 1 | 2 | 3;
  /** Written to stdout (data only — never diagnostics). */
  out: string;
  /** Written to stderr (progress, diagnostics, usage). */
  err: string;
}

export interface AnalyzeOptions {
  projectRoot: string;
  offline: boolean;
  config: TrustGraphConfig;
  clock?: Clock;
  fetchFn?: typeof fetch;
}

export interface AnalysisOutcome {
  report: AnalysisReport;
  exitCode: 0 | 1 | 3;
}

/** Full pipeline: inventory → graph → enrich → policy → report. */
export async function runAnalysis(opts: AnalyzeOptions): Promise<AnalysisOutcome> {
  const clock = opts.clock ?? { now: () => new Date() };
  const reader = new NodeFileReader({ projectRoot: opts.projectRoot });
  const inventory = await collectInventory(
    opts.projectRoot,
    reader,
    defaultAdapters,
    undefined,
    clock,
  );

  const graph = buildGraph({ components: inventory.components, edges: inventory.edges });

  let matches: Awaited<ReturnType<OsvProvider["query"]>>["matches"] = [];
  const coverage: AnalysisReport["coverage"] = [];
  let allDiagnostics: Diagnostic[] = inventory.diagnostics;

  if (!opts.offline && opts.config.sources?.advisories?.includes("osv")) {
    const provider = new OsvProvider({
      clock,
      ...(opts.fetchFn !== undefined ? { fetchFn: opts.fetchFn } : {}),
    });
    const result = await provider.query(inventory.components);
    matches = result.matches;
    coverage.push(result.coverage);
    allDiagnostics = [...allDiagnostics, ...result.diagnostics];
  } else {
    for (const source of opts.config.sources?.advisories ?? []) {
      coverage.push({ source, status: "disabled", attempted: 0, checked: 0 });
    }
  }

  const { findings, evidence: advisoryEvidence } = matchesToFindings(matches);
  attachRemediation(findings, matches, graph);
  const evidence = [...advisoryEvidence, ...inventory.components.flatMap((c) => c.evidence)];

  // Provenance attestations listed in config are verified and fed to
  // the policy layer — a file that cannot be read yields "missing",
  // never silently skipped.
  const provenance: ProvenanceInput[] = [];
  for (const path of opts.config.trust?.attestations ?? []) {
    let result: {
      status: ProvenanceInput["status"];
      depth?: ProvenanceInput["depth"];
      subjectName?: string;
      diagnostics: Diagnostic[];
    };
    try {
      const content = await reader.readFile(path);
      result = await verifyAttestation(
        { filePath: path, content, sha256: createHash("sha256").update(content).digest("hex") },
        { ...(opts.config.trust !== undefined ? { policy: opts.config.trust } : {}) },
      );
    } catch {
      result = { status: "missing" as const, diagnostics: [] };
    }
    provenance.push({
      status: result.status,
      ...(result.depth !== undefined ? { depth: result.depth } : {}),
      ...(result.subjectName !== undefined ? { subjectComponentId: result.subjectName } : {}),
    });
    for (const d of result.diagnostics) allDiagnostics.push(d);
  }

  allDiagnostics = [...allDiagnostics, ...graph.diagnostics];
  const evaluated = evaluatePolicies(
    {
      graph,
      findings,
      components: inventory.components,
      edges: inventory.edges,
      evidence,
      coverage,
      diagnostics: allDiagnostics,
      ...(provenance.length > 0 ? { provenance } : {}),
    },
    defaultPolicies,
    opts.config.policies ?? {},
  );

  const report = buildReport({
    meta: {
      toolVersion: TOOL_VERSION,
      rulesetVersion: RULESET_VERSION,
      analyzedAt: clock.now().toISOString(),
      inputDigests: inventory.inputDigests,
    },
    components: inventory.components,
    edges: inventory.edges,
    findings: [...findings, ...evaluated.findings],
    coverage,
    policyResults: evaluated.results,
    evidence,
    diagnostics: allDiagnostics,
  });

  const blocking = opts.config.blocking;
  const anyBlockingFail = evaluated.results.some(
    (r) => r.status === "fail" && (blocking === undefined || blocking.includes(r.policyId)),
  );
  return { report, exitCode: anyBlockingFail ? 1 : 0 };
}
