import type { Detector, Finding } from "./types.js";
import {
  classifyOpenCondition,
  collectionPrefix,
  isProvablyFalse,
  lastSegment,
  resolveCondition,
} from "./shared.js";

/** A resource.data reference that is NOT request.resource.data. */
const SCOPED_BY_EXISTING_DOC = /(?<!request\.)resource\.data/;
const CONSTRAINS_INCOMING_DATA = /request\.resource\.data/;

export const unvalidatedWrite: Detector = {
  id: "UNVALIDATED_WRITE",
  severity: "medium",
  description: "Write permitted without validating the incoming data.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (lastSegment(match)?.kind !== "variable") continue;
      for (const allow of match.allows) {
        // Only update-capable verbs: create has no prior document state to
        // subvert and delete carries no incoming data.
        if (!allow.verbs.includes("update") && !allow.verbs.includes("write")) continue;
        const condition = allow.condition;
        if (condition === null) continue;
        if (classifyOpenCondition(condition, rules) !== null) continue; // open allows are already owned
        if (isProvablyFalse(condition)) continue;

        const resolved = resolveCondition(condition, rules);
        if (resolved.hasUnresolvedCall) continue; // cannot see the body: do not guess
        if (!SCOPED_BY_EXISTING_DOC.test(resolved.text)) continue;
        if (CONSTRAINS_INCOMING_DATA.test(resolved.text)) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `Writes to ${collectionPrefix(match.fullPath)} are scoped by fields of the existing document (resource.data) but the incoming data (request.resource.data) is never validated, so a permitted writer can overwrite the fields that scope access or write any document shape.`,
        });
      }
    }
    return findings;
  },
};
