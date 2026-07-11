import { describe, expect, it } from "vitest";
import { shouldFail } from "../../src/report/severity.js";
import type { Report, Severity } from "../../src/detectors/types.js";

function reportWith(...severities: Severity[]): Report {
  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const findings = severities.map((severity, i) => {
    summary[severity]++;
    return { id: "X", severity, path: "/x", line: i + 1, message: "m" };
  });
  return { findings, summary };
}

describe("shouldFail (CI exit-code threshold)", () => {
  it("never fails on an empty report", () => {
    for (const threshold of ["critical", "high", "medium", "low"] as const) {
      expect(shouldFail(reportWith(), threshold)).toBe(false);
    }
  });

  it("fails at the default threshold (high) for high and critical only", () => {
    expect(shouldFail(reportWith("critical"), "high")).toBe(true);
    expect(shouldFail(reportWith("high"), "high")).toBe(true);
    expect(shouldFail(reportWith("medium"), "high")).toBe(false);
    expect(shouldFail(reportWith("low"), "high")).toBe(false);
  });

  it("respects a critical-only threshold", () => {
    expect(shouldFail(reportWith("high"), "critical")).toBe(false);
    expect(shouldFail(reportWith("critical"), "critical")).toBe(true);
  });

  it("fails on anything at the low threshold", () => {
    expect(shouldFail(reportWith("low"), "low")).toBe(true);
  });
});
