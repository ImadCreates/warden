import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  collectionPrefix,
  hasReadVerb,
  hasWriteVerb,
  isRecursiveWildcard,
  opennessDetail,
} from "./shared.js";

export const publicWrite: Detector = {
  id: "PUBLIC_WRITE",
  severity: "critical",
  description: "Write access granted to any client unconditionally.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (isRecursiveWildcard(match)) continue; // RECURSIVE_WILDCARD_OPEN owns these
      for (const allow of match.allows) {
        // Write-only allows; anything also covering reads is OPEN_ACCESS.
        if (!hasWriteVerb(allow.verbs) || hasReadVerb(allow.verbs)) continue;
        const openness = classifyOpenCondition(allow.condition, rules);
        if (openness === null) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `This rule lets any client, signed in or not, create, modify, or delete documents under ${collectionPrefix(match.fullPath)}. ${opennessDetail(openness, allow.condition)}`,
        });
      }
    }
    return findings;
  },
};
