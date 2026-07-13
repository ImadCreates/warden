import type { Finding } from "../detectors/types.js";
import type { MatchBlock } from "../parser/types.js";

const COMMENT = "// Firewarden suggestion, review before shipping";
const USER_KEY_HINT = /user|uid|owner|author|member|account|email|profile/i;

function lastVariable(match: MatchBlock): string | null {
  for (let i = match.segments.length - 1; i >= 0; i--) {
    if (match.segments[i].kind !== "literal") return match.segments[i].name;
  }
  return null;
}

/**
 * Heuristic scope for the hardened rule, keyed by the match path shape:
 * a user-looking id variable gets an ownership check; anything else gets
 * the org/tenant pattern.
 */
function scopedCondition(match: MatchBlock): string {
  const variable = lastVariable(match);
  if (variable && USER_KEY_HINT.test(variable)) {
    return `request.auth != null && request.auth.uid == ${variable}`;
  }
  return "request.auth != null && resource.data.orgId == request.auth.token.orgId";
}

/**
 * Document field names referenced via resource.data.<field> or
 * request.resource.data.<field> in this match block's conditions. The
 * negative lookahead skips method calls (.keys(), .diff(), .affectedKeys()).
 * Used to seed a real hasOnly([...]) list so the UNVALIDATED_WRITE fix does
 * not degenerate to hasOnly([]), which would silently deny every write.
 */
function observedFields(match: MatchBlock): string[] {
  const fields = new Set<string>();
  for (const allow of match.allows) {
    if (!allow.condition) continue;
    for (const m of allow.condition.matchAll(/resource\.data\.([A-Za-z_$][A-Za-z0-9_$]*)(?!\s*\()/g)) {
      fields.add(m[1]);
    }
  }
  return [...fields];
}

/** Hardened-rule text for a finding. Always review before shipping. */
export function suggestRule(finding: Finding, match: MatchBlock): string {
  switch (finding.id) {
    case "RECURSIVE_WILDCARD_OPEN":
      return [
        COMMENT,
        "// Lock the catch-all, then grant access per collection explicitly.",
        `match ${match.path} {`,
        "  allow read, write: if false;",
        "}",
      ].join("\n");
    case "PUBLIC_READ":
      return `${COMMENT}\nallow read: if ${scopedCondition(match)};`;
    case "PUBLIC_WRITE":
      return `${COMMENT}\nallow write: if ${scopedCondition(match)};`;
    case "OPEN_ACCESS":
    case "AUTH_ONLY_NOT_AUTHZ":
      return `${COMMENT}\nallow read, write: if ${scopedCondition(match)};`;
    case "MISSING_TENANCY":
      return `${COMMENT}\nallow read, write: if request.auth != null && resource.data.orgId == request.auth.token.orgId;`;
    case "UNVALIDATED_WRITE": {
      const fields = observedFields(match);
      // Emit the fields actually referenced in the rules; the developer
      // reviews and adds any the rules never mentioned.
      const fieldList = fields.length
        ? `[${fields.map((f) => `'${f}'`).join(", ")}] /* review: add any fields the rules don't reference */`
        : "[/* TODO: list your document fields */]";
      return [
        COMMENT,
        "allow update: if request.auth != null",
        "  && resource.data.orgId == request.auth.token.orgId",
        "  && request.resource.data.orgId == resource.data.orgId",
        `  && request.resource.data.keys().hasOnly(${fieldList});`,
      ].join("\n");
    }
    default:
      return `${COMMENT}\nallow read, write: if false; // tighten before re-enabling`;
  }
}
