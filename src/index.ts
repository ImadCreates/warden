import { parse } from "./parser/parse.js";
import { detectors } from "./detectors/registry.js";
import { suggestRule } from "./fix/suggestRule.js";
import type { Finding, Report, Severity } from "./detectors/types.js";

export interface ScanOptions {
  /**
   * Attach a hardened-rule suggestion to each finding. Off by default so
   * the report shape stays stable for fixture ground truth and machine
   * consumers that only want findings.
   */
  suggestions?: boolean;
}

/** Public API: scan a firestore.rules source string and report findings. */
export function scan(rulesText: string, options: ScanOptions = {}): Report {
  const rules = parse(rulesText);
  const findings: Finding[] = detectors.flatMap((detector) => detector.run(rules));
  findings.sort((a, b) => a.line - b.line);

  if (options.suggestions) {
    const matchByPath = new Map(rules.allMatches.map((match) => [match.fullPath, match]));
    for (const finding of findings) {
      const match = matchByPath.get(finding.path);
      if (!match) continue;
      finding.suggestion = suggestRule(finding, match);
      // The finding anchors to the offending allow's line; carry that
      // allow's verbs so the test generator can assert the right ops.
      const allow = match.allows.find((candidate) => candidate.line === finding.line);
      if (allow) finding.verbs = allow.verbs;
    }
  }

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    summary[finding.severity]++;
  }
  return { findings, summary };
}

export { parse };
export { suggestRule } from "./fix/suggestRule.js";
export { generateTest } from "./fix/generateTest.js";
export type { Finding, Report, Severity, Detector } from "./detectors/types.js";
export type {
  AllowStmt,
  AllowVerb,
  FunctionDecl,
  MatchBlock,
  ParsedRules,
  PathSegment,
} from "./parser/types.js";
