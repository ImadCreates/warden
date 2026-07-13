import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  collectionPrefix,
  hasReadVerb,
  hasWriteVerb,
  isProvablyFalse,
  isRecursiveWildcard,
  opennessDetail,
} from "./shared.js";

/**
 * Calibration (real-world pass, 2026-07-11): unconditional READ is commonly
 * intentional — public content sites publish blog posts, schedules,
 * galleries. So this detector reports at LOW severity and stays entirely
 * silent when writes in the same match block are locked (`if false` or no
 * write allow at all): world-readable + client-unwritable is the
 * deliberate-public-content signal. It only speaks when the block also
 * accepts client writes, where world-readable user-generated data is worth
 * a nudge.
 */
export const publicRead: Detector = {
  id: "PUBLIC_READ",
  severity: "low",
  description: "Read access granted to any client unconditionally.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (isRecursiveWildcard(match)) continue; // RECURSIVE_WILDCARD_OPEN owns these

      const writeAllows = match.allows.filter((allow) => hasWriteVerb(allow.verbs));
      const writesLocked = writeAllows.every(
        (allow) => allow.condition !== null && isProvablyFalse(allow.condition),
      );
      if (writesLocked) continue; // deliberate public content ([] counts as locked)

      for (const allow of match.allows) {
        // Read-only allows; anything also covering writes is OPEN_ACCESS.
        if (!hasReadVerb(allow.verbs) || hasWriteVerb(allow.verbs)) continue;
        const openness = classifyOpenCondition(allow.condition, rules);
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
