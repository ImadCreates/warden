import type { Detector, Finding } from "./types.js";
import {
  AUTH_ONLY_CONDITIONS,
  classifyOpenCondition,
  collectionPrefix,
  isProvablyFalse,
  lastSegment,
  pathVariables,
  resolveCondition,
} from "./shared.js";

/**
 * References that scope access to a user or tenant. `resource.data` (the
 * EXISTING doc) counts; `request.resource.data` (the INCOMING write) does
 * not — that is shape validation, not tenant scoping — so it is excluded via
 * the same negative-lookbehind used by UNVALIDATED_WRITE.
 */
const SCOPING_REFERENCES = /request\.auth\.uid|(?<!request\.)resource\.data|request\.auth\.token/;

export const missingTenancy: Detector = {
  id: "MISSING_TENANCY",
  severity: "high",
  description: "Access not scoped to a user or tenant.",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      if (lastSegment(match)?.kind !== "variable") continue; // collection doc matches only
      for (const allow of match.allows) {
        // create-only allows write a NEW document; they cannot read or modify
        // another tenant's existing data, so tenancy does not apply. This also
        // keeps unauthenticated create-with-validation (waitlist/contact forms)
        // from being flagged once request.resource.data stops counting as scoping.
        if (allow.verbs.every((verb) => verb === "create")) continue;
        const condition = allow.condition;
        if (condition === null) continue;
        if (classifyOpenCondition(condition, rules) !== null) continue; // open allows are already owned
        if (isProvablyFalse(condition)) continue; // lockdown rules deny everything
        if (AUTH_ONLY_CONDITIONS.has(condition)) continue; // AUTH_ONLY_NOT_AUTHZ owns these

        const resolved = resolveCondition(condition, rules);
        if (resolved.hasUnresolvedCall) continue; // cannot see the body: do not guess

        const variables = pathVariables(match.fullPath);
        if (variables.some((name) => new RegExp(`\\b${name}\\b`).test(resolved.text))) continue;
        if (SCOPING_REFERENCES.test(resolved.text)) continue;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `Access to ${collectionPrefix(match.fullPath)} is not scoped to a user or tenant: the condition never references the path id variable (${lastSegment(match)!.name}), an owner check (request.auth.uid), or a tenant field, so one customer can read another customer's documents.`,
        });
      }
    }
    return findings;
  },
};
