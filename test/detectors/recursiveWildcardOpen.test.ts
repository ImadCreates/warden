import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("RECURSIVE_WILDCARD_OPEN", () => {
  it("emits exactly one finding for an open read+write wildcard (dedup with OPEN_ACCESS)", () => {
    const report = scan("match /{document=**} {\n  allow read, write: if true;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["RECURSIVE_WILDCARD_OPEN"]);
    expect(report.findings[0].severity).toBe("critical");
  });

  it("flags a nested recursive wildcard with its own path", () => {
    const report = scan("match /public/{doc=**} {\n  allow read, write;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      id: "RECURSIVE_WILDCARD_OPEN",
      path: "/public/{doc=**}",
      line: 2,
    });
    expect(report.findings[0].message).toContain("/public/{doc=**}");
  });

  it("stays quiet on a wildcard guarded by a runtime condition", () => {
    const report = scan(
      "match /{document=**} {\n  allow read: if request.auth.token.admin == true;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
