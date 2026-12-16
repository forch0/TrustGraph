import type { AdvisoryMatch } from "@trustgraph/advisories";
import { compareVersions, parseVersion } from "@trustgraph/advisories";
import type { Finding, RemediationAction } from "@trustgraph/core";
import type { DependencyGraph } from "@trustgraph/graph";

/**
 * Attach remediation actions to advisory findings: for each affected
 * component, the actionable output is the *direct* dependency to
 * change (transitives can't be bumped directly), plus the minimal
 * fixed version of the vulnerable package where the advisory records
 * one.
 */
export function attachRemediation(
  findings: Finding[],
  matches: AdvisoryMatch[],
  graph: DependencyGraph,
): void {
  const advisoryFor = (f: Finding): AdvisoryMatch | undefined =>
    matches.find(
      (m) => `finding-${m.advisory.source}-${m.advisory.sourceId}-${m.componentId}` === f.id,
    );

  for (const finding of findings) {
    const targetId = finding.componentIds[0];
    if (targetId === undefined) continue;
    const roots = graph.getDirectDependenciesFor(targetId);
    const match = advisoryFor(finding);
    const fixedVersion =
      match !== undefined ? minimalFixedVersion(match, targetId, graph) : undefined;

    if (roots.length === 0) {
      finding.actions = [
        {
          kind: "accept-risk",
          componentId: targetId,
          rationale:
            "no responsible direct dependency found (unreachable or malformed graph); manual investigation required",
        },
      ];
      continue;
    }
    finding.actions = roots.map((root) => ({
      kind: "upgrade-direct-dependency",
      componentId: root.id,
      ...(fixedVersion !== undefined ? { targetVersion: fixedVersion } : {}),
      rationale:
        fixedVersion !== undefined
          ? `${root.name} introduces ${targetId}; upgrade ${root.name} to a version resolving ${pkgName(targetId)} >= ${fixedVersion}`
          : `${root.name} introduces ${targetId}; no fixed version is published yet — consider removing or accepting risk`,
    }));
  }
}

function pkgName(componentId: string): string {
  const at = componentId.lastIndexOf("@");
  return at > 0 ? componentId.slice(0, at) : componentId;
}

/**
 * Smallest `fixed` bound strictly above the component's version across
 * the advisory's matching affected entries. undefined when none exists.
 */
function minimalFixedVersion(
  match: AdvisoryMatch,
  componentId: string,
  graph: DependencyGraph,
): string | undefined {
  const component = graph.getComponent(componentId);
  const current = component?.version !== undefined ? parseVersion(component.version) : undefined;
  const candidates: string[] = [];
  for (const aff of match.advisory.affected) {
    if (component?.name !== undefined && aff.packageName !== component.name) continue;
    for (const range of aff.ranges) {
      for (const e of range.events) {
        if (e.fixed !== undefined && parseVersion(e.fixed)) candidates.push(e.fixed);
      }
    }
  }
  const viable = candidates.filter((v) => {
    if (current === undefined) return true;
    const parsed = parseVersion(v);
    return parsed !== undefined && compareVersions(parsed, current) > 0;
  });
  viable.sort((a, b) => {
    const pa = parseVersion(a);
    const pb = parseVersion(b);
    return pa !== undefined && pb !== undefined ? compareVersions(pa, pb) : a.localeCompare(b);
  });
  return viable[0];
}
