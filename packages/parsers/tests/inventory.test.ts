import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { NodeFileReader } from "../src/file-reader.js";
import { collectInventory } from "../src/inventory.js";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));

describe("collectInventory", () => {
  it("merges manifest + lockfile evidence on the resolved component", async () => {
    const root = `${fixtures}/npm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));

    const alpha = inv.components.find((c) => c.id === "pkg:npm/alpha@1.0.0");
    expect(alpha).toBeDefined();
    expect(alpha?.direct).toBe(true);
    const kinds = alpha?.evidence.map((e) => e.kind).sort();
    expect(kinds).toEqual(["lockfile", "manifest"]);

    const gamma = inv.components.find((c) => c.id === "pkg:npm/gamma@3.2.1");
    expect(gamma?.direct).toBe(false);
    expect(gamma?.evidence.map((e) => e.kind)).toEqual(["lockfile"]);

    // No duplicate versionless manifest components remain.
    expect(inv.components.filter((c) => c.name === "alpha")).toHaveLength(1);
  });

  it("records sha256 input digests for reproducibility", async () => {
    const root = `${fixtures}/npm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(Object.keys(inv.inputDigests).sort()).toEqual(["package-lock.json", "package.json"]);
    expect(inv.inputDigests["package.json"]).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is deterministic across runs", async () => {
    const root = `${fixtures}/npm-nested`;
    const a = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    const b = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(JSON.stringify(a.components)).toBe(JSON.stringify(b.components));
    expect(JSON.stringify(a.edges)).toBe(JSON.stringify(b.edges));
  });

  it("flags detected-but-unsupported files instead of ignoring them", async () => {
    const root = `${fixtures}/npm-with-pnpm`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(inv.diagnostics.some((d) => d.code === "TG-INVENTORY-001")).toBe(true);
    expect("pnpm-lock.yaml" in inv.inputDigests).toBe(false);
  });

  it("surfaces malformed input as an error diagnostic", async () => {
    const root = `${fixtures}/npm-malformed`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(inv.diagnostics.some((d) => d.code === "TG-PARSE-001")).toBe(true);
  });
});
