import type { Detector, Finding } from "./types.js";
import {
  AUTH_ONLY_CONDITIONS,
  classifyOpenCondition,
  collectionPrefix,
  lastSegment,
  pathVariables,
} from "./shared.js";

/**
 * Names that plausibly key documents to a user. Calibration (real-world
 * pass, 2026-07-11): auth-only reads on broadcast data (e.g. prefecture
 * health notices under /prefectures/{prefectureId}/...) are intentional,
 * so on a leaf subcollection we require the PARENT id variable to look
 * like a user key before claiming "authenticated is not authorized".
 * When unsure, stay silent.
 */
const USER_KEY_HINT = /user|uid|owner|author|member|account|email|profile/i;

export const authOnlyNotAuthz: Detector = {
  id: "AUTH_ONLY_NOT_AUTHZ",
  severity: "medium",
  description: "Authentication check used where authorization is required.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      // Only document-scoped matches with an id variable (or a recursive
      // wildcard, where "any signed-in user" means the whole database).
      if (lastSegment(match)?.kind === "literal") continue;

      // Leaf subcollection: silent unless the parent id variable is
      // plausibly a user key (per-user data, not broadcast data).
      const variables = pathVariables(match.fullPath);
      if (variables.length >= 2 && !USER_KEY_HINT.test(variables[variables.length - 2])) continue;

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
