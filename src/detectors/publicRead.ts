import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  collectionPrefix,
  hasReadVerb,
  hasWriteVerb,
  isRecursiveWildcard,
  opennessDetail,
} from "./shared.js";

export const publicRead: Detector = {
  id: "PUBLIC_READ",
  severity: "high",
  description: "Read access granted to any client unconditionally.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (isRecursiveWildcard(match)) continue; // RECURSIVE_WILDCARD_OPEN owns these
      for (const allow of match.allows) {
        // Read-only allows; anything also covering writes is OPEN_ACCESS.
        if (!hasReadVerb(allow.verbs) || hasWriteVerb(allow.verbs)) continue;
        const openness = classifyOpenCondition(allow.condition);
        if (openness === null) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `This rule lets any client, signed in or not, read every document under ${collectionPrefix(match.fullPath)}. ${opennessDetail(openness, allow.condition)}`,
        });
      }
    }
    return findings;
  },
};
