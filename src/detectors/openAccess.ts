import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  collectionPrefix,
  hasReadVerb,
  hasWriteVerb,
  isRecursiveWildcard,
  opennessDetail,
} from "./shared.js";

export const openAccess: Detector = {
  id: "OPEN_ACCESS",
  severity: "critical",
  description: "Read and write access granted unconditionally.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (isRecursiveWildcard(match)) continue; // RECURSIVE_WILDCARD_OPEN owns these
      for (const allow of match.allows) {
        if (!hasReadVerb(allow.verbs) || !hasWriteVerb(allow.verbs)) continue;
        const openness = classifyOpenCondition(allow.condition, rules);
        if (openness === null) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `This rule lets any client, signed in or not, read and write every document under ${collectionPrefix(match.fullPath)}. ${opennessDetail(openness, allow.condition)}`,
        });
      }
    }
    return findings;
  },
};
