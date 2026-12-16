export { matchesToFindings } from "./findings.js";
export { BoundedHttpClient, HttpError, type BoundedHttpClientOptions } from "./http.js";
export { OsvProvider, type OsvProviderOptions } from "./osv.js";
export { compareVersions, evaluateAffected, parseVersion } from "./semver-match.js";
export type {
  Advisory,
  AdvisoryMatch,
  AdvisoryProvider,
  AdvisoryQueryResult,
  AffectedPackage,
  AffectedRange,
  MatchState,
} from "./types.js";
