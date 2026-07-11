import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("RECURSIVE_WILDCARD_OPEN (calibrated: verb-aware severity)", () => {
  it("keeps an open read+write wildcard at critical, deduped to one finding", () => {
    const report = scan("match /{document=**} {\n  allow read, write: if true;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["RECURSIVE_WILDCARD_OPEN"]);
    expect(report.findings[0].severity).toBe("critical");
    expect(report.findings[0].message).toContain("blanket access");
  });

  it("drops a read-only open wildcard to medium with a read-scoped message", () => {
    const report = scan("match /{path=**}/items/{itemId} {\n  allow read;\n  allow write: if false;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "RECURSIVE_WILDCARD_OPEN", severity: "medium" });
    expect(report.findings[0].message).toContain("blanket read access");
  });

  it("keeps a write-only open wildcard at critical", () => {
    const report = scan("match /{document=**} {\n  allow write: if true;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "RECURSIVE_WILDCARD_OPEN", severity: "critical" });
    expect(report.findings[0].message).toContain("blanket write access");
  });

  it("flags a nested recursive wildcard with its own path", () => {
    const report = scan("match /public/{doc=**} {\n  allow read, write;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      id: "RECURSIVE_WILDCARD_OPEN",
      path: "/public/{doc=**}",
      line: 2,
      severity: "critical",
    });
  });

  it("stays quiet on a wildcard guarded by a runtime condition", () => {
    const report = scan(
      "match /{document=**} {\n  allow read: if request.auth.token.admin == true;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
