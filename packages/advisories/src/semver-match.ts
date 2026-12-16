import type { AffectedPackage, MatchState } from "./types.js";

/**
 * Does `version` fall inside the affected ranges/versions of `pkg`?
 * Returns "affected" | "unaffected" | "unknown" — never guesses.
 *
 * Minimal semver comparison, dependency-free: parses MAJOR.MINOR.PATCH
 * with optional prerelease tag and compares per semver rules. Ranges
 * with non-semver bounds yield "unknown" rather than a false answer.
 */
export function evaluateAffected(version: string, pkg: AffectedPackage): MatchState | "unaffected" {
  if (pkg.versions.includes(version)) return "affected";

  let verdict: MatchState | "unaffected" = "unaffected";
  for (const range of pkg.ranges) {
    if (range.type !== "SEMVER") return "unknown"; // can't evaluate honestly
    const r = evaluateRange(version, range.events);
    if (r === "affected") return "affected";
    if (r === "unknown") verdict = "unknown";
  }
  return verdict;
}

interface CmpEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

/**
 * OSV event-stream evaluation: "introduced" opens an affected interval,
 * "fixed" / "last_affected" close it. `introduced: "0"` means "from the
 * beginning".
 */
function evaluateRange(version: string, events: CmpEvent[]): MatchState | "unaffected" {
  const v = parseVersion(version);
  if (!v) return "unknown";

  let inRange = false;
  for (const e of events) {
    if (e.introduced !== undefined) {
      if (e.introduced === "0" || e.introduced === "") {
        inRange = true;
      } else {
        const bound = parseVersion(e.introduced);
        if (!bound) return "unknown";
        inRange = compareVersions(v, bound) >= 0;
      }
    } else if (e.fixed !== undefined) {
      const bound = parseVersion(e.fixed);
      if (!bound) return "unknown";
      if (inRange && compareVersions(v, bound) < 0) return "affected";
      inRange = false;
    } else if (e.last_affected !== undefined) {
      const bound = parseVersion(e.last_affected);
      if (!bound) return "unknown";
      if (inRange && compareVersions(v, bound) <= 0) return "affected";
      inRange = false;
    }
  }
  return "unaffected";
}

interface ParsedVersion {
  core: [number, number, number];
  prerelease: string[];
}

const VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseVersion(v: string): ParsedVersion | undefined {
  const m = VERSION_RE.exec(v.trim());
  if (!m) return undefined;
  return {
    core: [Number(m[1]), Number(m[2]), Number(m[3])],
    prerelease: m[4] !== undefined ? m[4].split(".") : [],
  };
}

/** semver ordering: release > any prerelease; numeric ids < alpha ids. */
export function compareVersions(a: ParsedVersion, b: ParsedVersion): number {
  for (let i = 0; i < 3; i++) {
    const d = (a.core[i] ?? 0) - (b.core[i] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  const ap = a.prerelease;
  const bp = b.prerelease;
  if (ap.length === 0 && bp.length === 0) return 0;
  if (ap.length === 0) return 1; // release outranks prerelease
  if (bp.length === 0) return -1;
  for (let i = 0; i < Math.max(ap.length, bp.length); i++) {
    const x = ap[i];
    const y = bp[i];
    if (x === undefined) return -1; // shorter prerelease loses
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x) ? Number(x) : undefined;
    const yn = /^\d+$/.test(y) ? Number(y) : undefined;
    if (xn !== undefined && yn !== undefined) {
      if (xn !== yn) return Math.sign(xn - yn);
    } else if (xn !== undefined) {
      return -1; // numeric < alphanumeric
    } else if (yn !== undefined) {
      return 1;
    } else {
      const c = x.localeCompare(y);
      if (c !== 0) return c;
    }
  }
  return 0;
}
