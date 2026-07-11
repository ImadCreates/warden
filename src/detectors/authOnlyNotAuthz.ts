import type { Detector, Finding } from "./types.js";
import { AUTH_ONLY_CONDITIONS, classifyOpenCondition, collectionPrefix, lastSegment } from "./shared.js";

export const authOnlyNotAuthz: Detector = {
  id: "AUTH_ONLY_NOT_AUTHZ",
  severity: "high",
  description: "Authentication check used where authorization is required.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      // Only document-scoped matches with an id variable (or a recursive
      // wildcard, where "any signed-in user" means the whole database).
      if (lastSegment(match)?.kind === "literal") continue;
      for (const allow of match.allows) {
        if (allow.condition === null) continue;
        if (classifyOpenCondition(allow.condition) !== null) continue; // open allows are already owned
        if (!AUTH_ONLY_CONDITIONS.has(allow.condition)) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `Any signed-in user can access documents under ${collectionPrefix(match.fullPath)} regardless of ownership. \`${allow.condition}\` checks authentication (who is logged in), not authorization (what they may access).`,
        });
      }
    }
    return findings;
  },
};
