import type { Detector, Finding } from "./types.js";
import { isProvablyTrue } from "./constEval.js";

/**
 * Why an allow statement is considered open:
 * - "missing":      no `if` clause at all (Firestore treats it as `if true`)
 * - "literal-true": the condition is exactly `true`
 * - "tautology":    a constant expression that provably evaluates to true
 */
export type Openness = "missing" | "literal-true" | "tautology";

export function classifyOpenCondition(condition: string | null): Openness | null {
  if (condition === null) return "missing";
  if (condition === "true") return "literal-true";
  if (isProvablyTrue(condition)) return "tautology";
  return null;
}

/** "/users/{userId}" -> "/users"; a bare wildcard match -> "/". */
export function collectionPrefix(fullPath: string): string {
  let prefix = fullPath;
  for (;;) {
    const stripped = prefix.replace(/\/\{[^}]*\}$/, "");
    if (stripped === prefix) break;
    prefix = stripped;
  }
  return prefix === "" ? "/" : prefix;
}

export const openAccess: Detector = {
  id: "OPEN_ACCESS",
  severity: "critical",
  run(rules) {
    const findings: Finding[] = [];
    for (const match of rules.allMatches) {
      for (const allow of match.allows) {
        if (!allow.verbs.includes("read") || !allow.verbs.includes("write")) continue;
        const openness = classifyOpenCondition(allow.condition);
        if (openness === null) continue;

        const base = `This rule lets any client, signed in or not, read and write every document under ${collectionPrefix(match.fullPath)}.`;
        const detail =
          openness === "literal-true"
            ? "`if true` disables all access control."
            : openness === "missing"
              ? "An `allow` with no condition defaults to open access."
              : `The condition \`${allow.condition}\` always evaluates to true, disabling all access control.`;

        findings.push({
          id: this.id,
          severity: this.severity,
          path: match.fullPath,
          line: allow.line,
          message: `${base} ${detail}`,
        });
      }
    }
    return findings;
  },
};
