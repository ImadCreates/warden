import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("PUBLIC_READ", () => {
  it("flags get/list opened by a tautology", () => {
    const report = scan("match /a/{id} {\n  allow get, list: if 1 == 1;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "PUBLIC_READ", severity: "high", line: 2 });
    expect(report.findings[0].message).toContain("`1 == 1`");
  });

  it("stays quiet on a runtime-scoped read", () => {
    const report = scan(
      "match /a/{id} {\n  allow read: if request.auth != null && request.auth.uid == id;\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("leaves open reads inside recursive wildcard matches to RECURSIVE_WILDCARD_OPEN", () => {
    const report = scan("match /{document=**} {\n  allow read: if true;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["RECURSIVE_WILDCARD_OPEN"]);
  });
});
