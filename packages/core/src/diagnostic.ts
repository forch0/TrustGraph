/**
 * A structured diagnostic. `code` is a stable machine-readable
 * identifier ("TG-<area>-<nnn>") safe for tests and CI assertions.
 */
export interface Diagnostic {
  code: string;
  severity: "error" | "warning" | "info";
  message: string;
  sourceFile?: string;
  details?: Record<string, unknown>;
}
