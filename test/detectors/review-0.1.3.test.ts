import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

// Issue #1: openness detectors must see through same-file functions.
describe("openness through same-file functions", () => {
  it("flags a constant-tautology hidden behind a function as OPEN_ACCESS/critical", () => {
    const report = scan(
      [
        "rules_version = '2';",
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    function isOpen() { return true; }",
        "    match /secrets/{id} {",
        "      allow read, write: if isOpen();",
        "    }",
        "  }",
        "}",
      ].join("\n"),
    );
    expect(report.findings.map((f) => f.id)).toEqual(["OPEN_ACCESS"]);
    expect(report.findings[0].severity).toBe("critical");
  });

  it("does NOT treat an opaque (unresolved) function call as open", () => {
    const report = scan(
      "match /secrets/{id} {\n  allow read, write: if isAdmin();\n}",
    );
    // isAdmin() has no visible body -> must not be OPEN_ACCESS
    expect(report.findings.map((f) => f.id)).not.toContain("OPEN_ACCESS");
  });

  it("does not over-flag a function that resolves to a runtime check", () => {
    const report = scan(
      [
        "function isSignedIn() { return request.auth != null; }",
        "match /secrets/{id} {",
        "  allow read, write: if isSignedIn();",
        "}",
      ].join("\n"),
    );
    expect(report.findings.map((f) => f.id)).not.toContain("OPEN_ACCESS");
  });
});

// Issue #2: request.resource.data is validation, not tenant scoping.
describe("request.resource.data is not tenant scoping", () => {
  it("fires MISSING_TENANCY when the only 'scoping' is incoming-data validation", () => {
    const report = scan(
      "match /things/{id} {\n  allow update: if request.resource.data.role == 'member';\n}",
    );
    expect(report.findings.map((f) => f.id)).toContain("MISSING_TENANCY");
  });

  it("stays silent on an unauthenticated create-with-validation (waitlist pattern)", () => {
    const report = scan(
      [
        "match /waitlist/{entryId} {",
        "  allow create: if request.resource.data.keys().hasOnly(['email', 'joinedAt', 'source']);",
        "  allow read, update, delete: if false;",
        "}",
      ].join("\n"),
    );
    expect(report.findings).toEqual([]);
  });
});
