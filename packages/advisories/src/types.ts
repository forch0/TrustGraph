import type { Component, Diagnostic, SourceCoverage } from "@trustgraph/core";

export interface AffectedEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface AffectedRange {
  type: string; // "SEMVER" | "ECOSYSTEM" | "GIT" | ...
  events: AffectedEvent[];
}

export interface AffectedPackage {
  packageName: string;
  ecosystem?: string;
  ranges: AffectedRange[];
  /** Explicitly enumerated affected versions. */
  versions: string[];
}

/** Normalised vulnerability record, source-agnostic. */
export interface Advisory {
  sourceId: string;
  aliases: string[];
  summary: string;
  details?: string;
  published?: string;
  modified?: string;
  /** Free-form severity label from the source (e.g. "HIGH"), if any. */
  severityLabel?: string;
  /** Data source id, e.g. "osv". */
  source: string;
  /** ISO-8601 retrieval timestamp (or cache fetch time). */
  retrievedAt: string;
  /** True when served from a cache entry past its freshness TTL. */
  stale?: boolean;
  affected: AffectedPackage[];
}

export type MatchState = "affected" | "unknown";

/**
 * A component↔advisory match. Only "affected" and "unknown" exist:
 * "not affected" is not represented — an unaffecting record produces
 * no match at all.
 */
export interface AdvisoryMatch {
  componentId: string;
  advisory: Advisory;
  state: MatchState;
}

export interface AdvisoryQueryResult {
  matches: AdvisoryMatch[];
  coverage: SourceCoverage;
  diagnostics: Diagnostic[];
}

export interface AdvisoryProvider {
  /** Stable provider id, e.g. "osv". */
  readonly id: string;
  query(components: Component[]): Promise<AdvisoryQueryResult>;
}
