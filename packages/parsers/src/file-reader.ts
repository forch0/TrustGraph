import { constants } from "node:fs";
import { access, readFile, realpath, stat } from "node:fs/promises";
import { resolve, sep } from "node:path";
import type { FileReader } from "@trustgraph/core";

export class InputError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "InputError";
  }
}

export interface NodeFileReaderOptions {
  /** Absolute project root; reads are confined beneath it. */
  projectRoot: string;
  /** Maximum file size in bytes. Default 10 MiB. */
  maxFileBytes?: number;
}

/**
 * Bounded, confined FileReader over the real filesystem.
 * - Paths resolving outside projectRoot are rejected (TG-READ-002).
 * - Symlinks pointing outside projectRoot are rejected (TG-READ-003).
 * - Files over maxFileBytes are rejected before reading (TG-READ-004).
 */
export class NodeFileReader implements FileReader {
  private readonly root: string;
  private readonly maxFileBytes: number;

  constructor(options: NodeFileReaderOptions) {
    this.root = resolve(options.projectRoot);
    this.maxFileBytes = options.maxFileBytes ?? 10 * 1024 * 1024;
  }

  async exists(path: string): Promise<boolean> {
    try {
      await access(this.confine(path), constants.R_OK);
      return true;
    } catch {
      return false;
    }
  }

  async readFile(path: string): Promise<string> {
    const absolute = this.confine(path);
    const st = await stat(absolute).catch(() => {
      throw new InputError("TG-READ-001", `Cannot read file: ${path}`);
    });
    if (!st.isFile()) throw new InputError("TG-READ-001", `Not a regular file: ${path}`);
    if (st.size > this.maxFileBytes) {
      throw new InputError(
        "TG-READ-004",
        `File exceeds size limit (${st.size} > ${this.maxFileBytes} bytes): ${path}`,
      );
    }
    const real = await realpath(absolute);
    if (!real.startsWith(this.root + sep) && real !== this.root) {
      throw new InputError("TG-READ-003", `Symlink escapes project root: ${path}`);
    }
    return readFile(real, "utf8");
  }

  private confine(path: string): string {
    const absolute = resolve(this.root, path);
    if (!absolute.startsWith(this.root + sep) && absolute !== this.root) {
      throw new InputError("TG-READ-002", `Path escapes project root: ${path}`);
    }
    return absolute;
  }
}
