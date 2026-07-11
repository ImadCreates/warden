import type { Report, Severity } from "../detectors/types.js";

/** Display order for grouped output, most severe first. */
export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low"];

const RANK: Record<Severity, number> = { critical: 3, high: 2, medium: 1, low: 0 };

export function atLeast(severity: Severity, threshold: Severity): boolean {
  return RANK[severity] >= RANK[threshold];
}

/** CI fails when any finding is at or above the threshold severity. */
export function shouldFail(report: Report, threshold: Severity): boolean {
  return report.findings.some((finding) => atLeast(finding.severity, threshold));
}
