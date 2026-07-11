import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("OPEN_ACCESS", () => {
  it("uses a distinct message for an allow with no condition", () => {
    const report = scan("match /things/{id} {\n  allow read, write;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      id: "OPEN_ACCESS",
      severity: "critical",
      path: "/things/{id}",
      line: 2,
    });
    expect(report.findings[0].message).toContain("no condition");
  });

  it("leaves read-only and write-only open allows to PUBLIC_READ/PUBLIC_WRITE", () => {
    const report = scan(
      "match /a/{id} {\n  allow read: if true;\n  allow update: if request.auth.uid == id;\n}\nmatch /b/{id} {\n  allow write: if true;\n}",
    );
    expect(report.findings.map((f) => f.id).sort()).toEqual(["PUBLIC_READ", "PUBLIC_WRITE"]);
  });

  it("claims mixed-verb open allows that cover both sides (read + create)", () => {
    const report = scan("match /m/{id} {\n  allow read, create: if true;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["OPEN_ACCESS"]);
  });
});
