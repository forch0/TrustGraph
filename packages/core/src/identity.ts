/**
 * Package URL (purl) helpers. Identity is never a bare display name —
 * the purl captures ecosystem, namespace, name, and version.
 *
 * https://github.com/package-url/purl-spec
 */
export interface ParsedPurl {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
  qualifiers?: Record<string, string>;
  subpath?: string;
}

const PURL_RE = /^pkg:([a-z][a-z0-9.+-]*)\/(.+)$/;

export function parsePurl(purl: string): ParsedPurl | undefined {
  const match = PURL_RE.exec(purl.trim().toLowerCase());
  if (!match) return undefined;
  const type = match[1];
  let rest = match[2];
  if (!type || !rest) return undefined;

  let subpath: string | undefined;
  const hash = rest.indexOf("#");
  if (hash !== -1) {
    subpath = rest.slice(hash + 1) || undefined;
    rest = rest.slice(0, hash);
  }

  let qualifiers: Record<string, string> | undefined;
  const qmark = rest.indexOf("?");
  if (qmark !== -1) {
    qualifiers = {};
    for (const pair of rest.slice(qmark + 1).split("&")) {
      const [k, v] = pair.split("=", 2);
      if (k && v !== undefined) qualifiers[k] = decodeURIComponent(v);
    }
    rest = rest.slice(0, qmark);
  }

  let version: string | undefined;
  const at = rest.lastIndexOf("@");
  if (at !== -1) {
    version = rest.slice(at + 1) || undefined;
    rest = rest.slice(0, at);
  }

  const segments = rest.split("/").filter(Boolean).map(decodeURIComponent);
  if (segments.length === 0) return undefined;
  const name = segments[segments.length - 1];
  if (!name) return undefined;
  const namespace = segments.length > 1 ? segments.slice(0, -1).join("/") : undefined;

  const result: ParsedPurl = { type, name };
  if (namespace !== undefined) result.namespace = namespace;
  if (version !== undefined) result.version = version;
  if (qualifiers !== undefined) result.qualifiers = qualifiers;
  if (subpath !== undefined) result.subpath = subpath;
  return result;
}

/** Build an npm purl. `@scope/name@1.2.3` → pkg:npm/scope/name@1.2.3 */
export function buildNpmPurl(name: string, version?: string): string {
  const withoutAt = name.startsWith("@") ? name.slice(1) : name;
  const encoded = withoutAt
    .split("/")
    .map((s) => encodeURIComponent(s.toLowerCase()))
    .join("/");
  return `pkg:npm/${encoded}${version ? `@${encodeURIComponent(version)}` : ""}`;
}

/** Stable component id from the strongest available identity. */
export function componentId(name: string, version?: string, ecosystem?: string): string {
  if (ecosystem === "npm") return buildNpmPurl(name, version);
  const base = ecosystem ? `${ecosystem}:${name}` : name;
  return version ? `${base}@${version}` : base;
}
