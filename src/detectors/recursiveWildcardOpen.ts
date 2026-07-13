import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  hasReadVerb,
  hasWriteVerb,
  isRecursiveWildcard,
  opennessDetail,
} from "./shared.js";

/**
 * Calibration (real-world pass, 2026-07-11): verb-aware severity. An open
 * read+write (or write) wildcard is the classic whole-database hole and
 * stays critical. A read-only open wildcard is commonly a deliberate
 * collection-group read of public content — still worth surfacing (it
 * matches every present and future subcollection of that name), but at
 * medium and without failing CI.
 */
export const recursiveWildcardOpen: Detector = {
  id: "RECURSIVE_WILDCARD_OPEN",
  severity: "critical",
  description: "Recursive wildcard match grants blanket access to the whole database.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (!isRecursiveWildcard(match)) continue;
      for (const allow of match.allows) {
        const openness = classifyOpenCondition(allow.condition, rules);
        if (openness === null) continue;

        const write = hasWriteVerb(allow.verbs);
        const read = hasReadVerb(allow.verbs);
        const access = read && write ? "blanket access" : write ? "blanket write access" : "blanket read access";

        findings.push({
          id: this.id,
          severity: write ? "critical" : "medium",
          path: match.fullPath,
          line: allow.line,
          message: `This rule matches every document in the entire database via the recursive wildcard ${match.path} and grants ${access}. ${opennessDetail(openness, allow.condition)}`,
        });
      }
    }
    return findings;
  },
};
