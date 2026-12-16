import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { InputError, NodeFileReader } from "../src/file-reader.js";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));
const root = `${fixtures}/npm-basic`;

describe("NodeFileReader", () => {
  it("reads files under the project root", async () => {
    const reader = new NodeFileReader({ projectRoot: root });
    const content = await reader.readFile("package.json");
    expect(content).toContain("fixture-app");
  });

  it("rejects paths escaping the project root", async () => {
    const reader = new NodeFileReader({ projectRoot: root });
    await expect(reader.readFile("../../outside.txt")).rejects.toMatchObject({
      code: "TG-READ-002",
    });
    await expect(reader.readFile("..")).rejects.toMatchObject({ code: "TG-READ-002" });
  });

  it("rejects missing files with TG-READ-001", async () => {
    const reader = new NodeFileReader({ projectRoot: root });
    await expect(reader.readFile("nope.json")).rejects.toBeInstanceOf(InputError);
    await expect(reader.readFile("nope.json")).rejects.toMatchObject({ code: "TG-READ-001" });
  });

  it("enforces the size limit", async () => {
    const reader = new NodeFileReader({ projectRoot: root, maxFileBytes: 10 });
    await expect(reader.readFile("package.json")).rejects.toMatchObject({ code: "TG-READ-004" });
  });

  it("exists() returns false for missing files without throwing", async () => {
    const reader = new NodeFileReader({ projectRoot: root });
    expect(await reader.exists("package.json")).toBe(true);
    expect(await reader.exists("yarn.lock")).toBe(false);
  });
});
