import { describe, expect, it } from "vitest";
import { renderPretty } from "../../src/report/pretty.js";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";
import type { Report } from "../../src/detectors/types.js";

describe("pretty reporter", () => {
  const report = scan(fixture("open-readwrite.rules"));
  const output = renderPretty(report, "firestore.rules");

  it("groups findings under a severity header", () => {
    expect(output).toContain("CRITICAL");
  });

  it("prints file:line, detector id, and path", () => {
    expect(output).toContain("firestore.rules:5");
    expect(output).toContain("OPEN_ACCESS");
    expect(output).toContain("/users/{userId}");
  });

  it("prints the finding message", () => {
    expect(output).toContain("`if true` disables all access control.");
  });

  it("ends with a severity summary", () => {
    expect(output).toContain("1 critical, 0 high, 0 medium, 0 low");
  });

  it("prints a clean bill of health for zero findings", () => {
    const clean = renderPretty(scan(fixture("users-owner.rules")), "firestore.rules");
    expect(clean).toContain("no findings");
  });

  it("prints the suggested fix when a finding carries one", () => {
    const withSuggestion: Report = {
      findings: [
        {
          id: "OPEN_ACCESS",
          severity: "critical",
          path: "/users/{userId}",
          line: 5,
          message: "msg",
          suggestion: "allow read, write: if request.auth != null && request.auth.uid == userId;",
        },
      ],
      summary: { critical: 1, high: 0, medium: 0, low: 0 },
    };
    const out = renderPretty(withSuggestion, "firestore.rules");
    expect(out).toContain("Suggested fix:");
    expect(out).toContain("request.auth.uid == userId");
  });
});
