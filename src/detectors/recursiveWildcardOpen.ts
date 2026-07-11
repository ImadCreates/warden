import type { Detector, Finding } from "./types.js";
import { classifyOpenCondition, isRecursiveWildcard, opennessDetail } from "./shared.js";

export const recursiveWildcardOpen: Detector = {
  id: "RECURSIVE_WILDCARD_OPEN",
  severity: "critical",
  description: "Recursive wildcard match grants blanket access to the whole database.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (!isRecursiveWildcard(match)) continue;
      for (const allow of match.allows) {
        const openness = classifyOpenCondition(allow.condition);
        if (openness === null) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `This rule matches every document in the entire database via the recursive wildcard ${match.path} and grants blanket access. ${opennessDetail(openness, allow.condition)}`,
        });
      }
    }
    return findings;
  },
};
