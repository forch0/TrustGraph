import { describe, expect, it } from "vitest";
import { compareVersions, evaluateAffected, parseVersion } from "../src/semver-match.js";
import type { AffectedPackage } from "../src/types.js";

const pkg = (ranges: AffectedPackage["ranges"], versions: string[] = []): AffectedPackage => ({
  packageName: "x",
  ranges,
  versions,
});

describe("parseVersion / compareVersions", () => {
  it("parses semver including prerelease", () => {
    expect(parseVersion("1.2.3")).toMatchObject({ core: [1, 2, 3], prerelease: [] });
    expect(parseVersion("v1.2.3-beta.1")?.prerelease).toEqual(["beta", "1"]);
    expect(parseVersion("not.a.version")).toBeUndefined();
    expect(parseVersion("1.2")).toBeUndefined(); // strict x.y.z
  });

  it("orders per semver rules", () => {
    const v = (s: string) => {
      const p = parseVersion(s);
      if (!p) throw new Error(`bad version ${s}`);
      return p;
    };
    expect(compareVersions(v("1.0.0"), v("1.0.0"))).toBe(0);
    expect(compareVersions(v("1.2.0"), v("1.10.0"))).toBeLessThan(0);
    expect(compareVersions(v("1.0.0-alpha"), v("1.0.0"))).toBeLessThan(0);
    expect(compareVersions(v("1.0.0-alpha.1"), v("1.0.0-alpha.beta"))).toBeLessThan(0);
    expect(compareVersions(v("1.0.0-2"), v("1.0.0-10"))).toBeLessThan(0);
  });
});

describe("evaluateAffected", () => {
  const range = (...events: AffectedPackage["ranges"][0]["events"]) => [{ type: "SEMVER", events }];

  it("matches inside an introduced/fixed interval", () => {
    const p = pkg(range({ introduced: "1.0.0" }, { fixed: "1.5.0" }));
    expect(evaluateAffected("1.2.0", p)).toBe("affected");
    expect(evaluateAffected("1.5.0", p)).toBe("unaffected");
    expect(evaluateAffected("0.9.0", p)).toBe("unaffected");
  });

  it("treats introduced:0 as from-the-beginning", () => {
    const p = pkg(range({ introduced: "0" }, { fixed: "4.17.21" }));
    expect(evaluateAffected("4.17.20", p)).toBe("affected");
    expect(evaluateAffected("4.17.21", p)).toBe("unaffected");
  });

  it("honours last_affected inclusively", () => {
    const p = pkg(range({ introduced: "2.0.0" }, { last_affected: "2.5.9" }));
    expect(evaluateAffected("2.5.9", p)).toBe("affected");
    expect(evaluateAffected("2.6.0", p)).toBe("unaffected");
  });

  it("handles multiple intervals", () => {
    const p = pkg(
      range(
        { introduced: "1.0.0" },
        { fixed: "1.2.0" },
        { introduced: "2.0.0" },
        { fixed: "2.3.0" },
      ),
    );
    expect(evaluateAffected("1.1.0", p)).toBe("affected");
    expect(evaluateAffected("1.5.0", p)).toBe("unaffected");
    expect(evaluateAffected("2.2.0", p)).toBe("affected");
    expect(evaluateAffected("2.3.0", p)).toBe("unaffected");
  });

  it("matches explicitly enumerated versions", () => {
    expect(evaluateAffected("3.0.0-rc.1", pkg([], ["3.0.0-rc.1"]))).toBe("affected");
    expect(evaluateAffected("3.0.0", pkg([], ["3.0.0-rc.1"]))).toBe("unaffected");
  });

  it("returns unknown for non-SEMVER ranges and bad versions", () => {
    expect(evaluateAffected("1.0.0", pkg([{ type: "ECOSYSTEM", events: [] }]))).toBe("unknown");
    expect(evaluateAffected("notsemver", pkg(range({ introduced: "0" }, { fixed: "9.9.9" })))).toBe(
      "unknown",
    );
  });
});
