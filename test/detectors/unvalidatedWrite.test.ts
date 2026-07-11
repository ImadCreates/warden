import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("UNVALIDATED_WRITE", () => {
  it("flags an update scoped only by mutable document state", () => {
    const report = scan(
      "match /inv/{id} {\n  allow update: if resource.data.orgId == request.auth.token.orgId;\n}",
    );
    expect(report.findings.map((f) => f.id)).toEqual(["UNVALIDATED_WRITE"]);
    expect(report.findings[0].severity).toBe("medium");
  });

  it("stays quiet when the incoming data is constrained", () => {
    const report = scan(
      "match /inv/{id} {\n  allow update: if resource.data.orgId == request.auth.token.orgId && request.resource.data.orgId == resource.data.orgId;\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("skips create-only allows (no prior document state to subvert)", () => {
    const report = scan(
      "match /inv/{id} {\n  allow create: if resource.data.orgId == request.auth.token.orgId;\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("skips delete-only allows (no incoming data to validate)", () => {
    const report = scan(
      "match /inv/{id} {\n  allow delete: if resource.data.orgId == request.auth.token.orgId;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
