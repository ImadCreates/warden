import { parse } from "./parser/parse.js";
import { detectors } from "./detectors/registry.js";
import type { Finding, Report, Severity } from "./detectors/types.js";

/** Public API: scan a firestore.rules source string and report findings. */
export function scan(rulesText: string): Report {
  const rules = parse(rulesText);
  const findings: Finding[] = detectors.flatMap((detector) => detector.run(rules));
  findings.sort((a, b) => a.line - b.line);

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    summary[finding.severity]++;
  }
  return { findings, summary };
}

export { parse };
export type { Finding, Report, Severity, Detector } from "./detectors/types.js";
export type {
  AllowStmt,
  AllowVerb,
  FunctionDecl,
  MatchBlock,
  ParsedRules,
  PathSegment,
} from "./parser/types.js";
