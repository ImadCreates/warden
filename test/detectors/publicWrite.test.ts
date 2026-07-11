import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("PUBLIC_WRITE", () => {
  it("flags an unconditional write-only allow with the no-condition message", () => {
    const report = scan("match /logs/{id} {\n  allow write;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "PUBLIC_WRITE", severity: "critical", line: 2 });
    expect(report.findings[0].message).toContain("no condition");
  });

  it("flags create/update/delete opened with if true", () => {
    const report = scan("match /logs/{id} {\n  allow create, update, delete: if true;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["PUBLIC_WRITE"]);
  });

  it("stays quiet on an owner-scoped write", () => {
    const report = scan(
      "match /logs/{id} {\n  allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
