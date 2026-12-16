import type { EvidenceReference } from "./evidence.js";

export interface Component {
  id: string;
  purl?: string;
  name: string;
  version?: string;
  ecosystem?: string;
  packageType?: string;
  direct: boolean;
  sourceFiles: string[];
  evidence: EvidenceReference[];
}

export interface DependencyEdge {
  from: string;
  to: string;
  relationship: "depends-on" | "provides" | "contains";
  scope?: "runtime" | "development" | "optional" | "unknown";
  sourceFile: string;
}
