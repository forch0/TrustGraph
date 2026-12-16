import { describe, expect, it } from "vitest";
import { buildNpmPurl, componentId, parsePurl } from "../src/identity.js";

describe("parsePurl", () => {
  it("parses a basic npm purl", () => {
    expect(parsePurl("pkg:npm/lodash@4.17.21")).toEqual({
      type: "npm",
      name: "lodash",
      version: "4.17.21",
    });
  });

  it("parses scoped packages into namespace", () => {
    expect(parsePurl("pkg:npm/%40scope/pkg@1.0.0")).toEqual({
      type: "npm",
      namespace: "@scope",
      name: "pkg",
      version: "1.0.0",
    });
    expect(parsePurl("pkg:npm/@scope/pkg@1.0.0")).toEqual({
      type: "npm",
      namespace: "@scope",
      name: "pkg",
      version: "1.0.0",
    });
  });

  it("parses qualifiers and subpath", () => {
    const parsed = parsePurl("pkg:npm/a/b@1.0.0?arch=x64&os=linux#lib/index.js");
    expect(parsed).toEqual({
      type: "npm",
      namespace: "a",
      name: "b",
      version: "1.0.0",
      qualifiers: { arch: "x64", os: "linux" },
      subpath: "lib/index.js",
    });
  });

  it("rejects non-purl strings", () => {
    expect(parsePurl("lodash@4.17.21")).toBeUndefined();
    expect(parsePurl("")).toBeUndefined();
    expect(parsePurl("pkg:")).toBeUndefined();
  });

  it("handles versionless purls", () => {
    expect(parsePurl("pkg:cargo/serde")).toEqual({ type: "cargo", name: "serde" });
  });
});

describe("buildNpmPurl", () => {
  it("builds purls for plain and scoped names", () => {
    expect(buildNpmPurl("lodash", "4.17.21")).toBe("pkg:npm/lodash@4.17.21");
    expect(buildNpmPurl("@scope/pkg", "1.0.0")).toBe("pkg:npm/scope/pkg@1.0.0");
  });

  it("omits version when absent rather than inventing one", () => {
    expect(buildNpmPurl("lodash")).toBe("pkg:npm/lodash");
  });

  it("round-trips through parsePurl", () => {
    const purl = buildNpmPurl("@scope/pkg", "2.0.0-beta.1");
    expect(parsePurl(purl)).toEqual({
      type: "npm",
      namespace: "scope",
      name: "pkg",
      version: "2.0.0-beta.1",
    });
  });
});

describe("componentId", () => {
  it("uses purl for npm", () => {
    expect(componentId("lodash", "4.17.21", "npm")).toBe("pkg:npm/lodash@4.17.21");
  });

  it("falls back to ecosystem-prefixed name@version", () => {
    expect(componentId("serde", "1.0.0", "cargo")).toBe("cargo:serde@1.0.0");
    expect(componentId("thing")).toBe("thing");
  });
});
