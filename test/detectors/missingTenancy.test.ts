import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("MISSING_TENANCY", () => {
  it("stays quiet when the condition calls a function it cannot see the body of", () => {
    const report = scan("match /x/{id} {\n  allow read: if isAdmin();\n}");
    expect(report.findings).toEqual([]);
  });

  it("flags a resolvable function chain that never scopes access", () => {
    const report = scan(
      [
        "function isSignedIn() {",
        "  return request.auth != null;",
        "}",
        "match /leads/{leadId} {",
        "  allow read: if isSignedIn() && request.time > timestamp.date(2020, 1, 1);",
        "}",
      ].join("\n"),
    );
    expect(report.findings.map((f) => f.id)).toEqual(["MISSING_TENANCY"]);
    expect(report.findings[0]).toMatchObject({ severity: "high", line: 5 });
  });

  it("counts an ancestor path variable as tenant scoping", () => {
    const report = scan(
      "match /orgs/{orgId} {\n  match /docs/{docId} {\n    allow read: if orgId == 'acme';\n  }\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("leaves the exact auth-only condition to AUTH_ONLY_NOT_AUTHZ", () => {
    const report = scan("match /users/{userId} {\n  allow read: if request.auth != null;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["AUTH_ONLY_NOT_AUTHZ"]);
  });

  it("does not flag a provably-false lockdown condition", () => {
    const report = scan("match /x/{id} {\n  allow read: if false;\n}");
    expect(report.findings).toEqual([]);
  });
});
