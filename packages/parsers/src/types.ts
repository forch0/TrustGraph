import type { Component, DependencyEdge, Diagnostic } from "@trustgraph/core";

export interface ParserInput {
  /** Path relative to the project root. */
  filePath: string;
  /** File contents, already read and size-checked by a FileReader. */
  content: string;
  /** SHA-256 hex digest of `content`. */
  sha256: string;
}

export interface ParseResult {
  components: Component[];
  edges: DependencyEdge[];
  diagnostics: Diagnostic[];
}

/**
 * An input adapter converts one supported file format into normalised
 * components, edges, and diagnostics. Parsing is pure: adapters never
 * read the filesystem, execute package code, or touch the network.
 */
export interface InputAdapter {
  /** Stable adapter id, e.g. "npm-package-json". */
  id: string;
  /** Which filenames this adapter handles (basename match). */
  detects(fileName: string): boolean;
  parse(input: ParserInput): ParseResult;
}
