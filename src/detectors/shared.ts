import { evaluateCondition, isProvablyTrue } from "./constEval.js";
import type { AllowVerb, MatchBlock, ParsedRules } from "../parser/types.js";

/**
 * Shared verdicts used by every detector. Detectors form a priority
 * ladder so each allow statement yields at most ONE finding:
 *
 *   RECURSIVE_WILDCARD_OPEN   wildcard matches own their open allows
 *   OPEN_ACCESS               open + covers a read verb AND a write verb
 *   PUBLIC_WRITE              open + write verbs only
 *   PUBLIC_READ               open + read verbs only
 *   AUTH_ONLY_NOT_AUTHZ       exactly `request.auth != null` (not open)
 *   MISSING_TENANCY           runtime condition with no scoping reference
 *   UNVALIDATED_WRITE         scoped by resource.data, incoming data unchecked
 *
 * The tiers are disjoint by construction: openness (via the constant
 * evaluator) gates the top four, the exact auth-only form is excluded
 * from MISSING_TENANCY, and UNVALIDATED_WRITE requires a resource.data
 * reference that MISSING_TENANCY forbids.
 */

export const READ_VERBS: ReadonlySet<AllowVerb> = new Set(["read", "get", "list"]);
export const WRITE_VERBS: ReadonlySet<AllowVerb> = new Set(["write", "create", "update", "delete"]);

export function hasReadVerb(verbs: AllowVerb[]): boolean {
  return verbs.some((verb) => READ_VERBS.has(verb));
}

export function hasWriteVerb(verbs: AllowVerb[]): boolean {
  return verbs.some((verb) => WRITE_VERBS.has(verb));
}

/**
 * Why an allow statement is considered open:
 * - "missing":      no `if` clause at all (Firestore treats it as `if true`)
 * - "literal-true": the condition is exactly `true`
 * - "tautology":    a constant expression that provably evaluates to true
 */
export type Openness = "missing" | "literal-true" | "tautology";

export function classifyOpenCondition(
  condition: string | null,
  rules?: ParsedRules,
): Openness | null {
  if (condition === null) return "missing";
  if (condition === "true") return "literal-true";
  if (isProvablyTrue(condition)) return "tautology";
  // Look through same-file functions: `if isOpen()` where isOpen returns a
  // constant tautology must still count as open. Guard: if any call is opaque
  // (no visible body), do NOT treat it as open.
  if (rules) {
    const resolved = resolveCondition(condition, rules);
    if (resolved.hasUnresolvedCall) return null;
    const inlined = inlineUserFunctions(condition, rules);
    if (inlined !== condition && isProvablyTrue(inlined)) return "tautology";
  }
  return null;
}

export function opennessDetail(openness: Openness, condition: string | null): string {
  switch (openness) {
    case "literal-true":
      return "`if true` disables all access control.";
    case "missing":
      return "An `allow` with no condition defaults to open access.";
    case "tautology":
      return `The condition \`${condition}\` always evaluates to true, disabling all access control.`;
  }
}

/** Lockdown conditions (`if false`) deny everything; nothing should flag them. */
export function isProvablyFalse(condition: string | null): boolean {
  if (condition === null) return false;
  const value = evaluateCondition(condition);
  return value.kind === "bool" && value.value === false;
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

export function isRecursiveWildcard(match: MatchBlock): boolean {
  return match.segments.some((segment) => segment.kind === "wildcard");
}

export function lastSegment(match: MatchBlock) {
  return match.segments[match.segments.length - 1];
}

/** All path variable names visible to a match, including ancestors'. */
export function pathVariables(fullPath: string): string[] {
  const names: string[] = [];
  for (const found of fullPath.matchAll(/\{([A-Za-z_$][A-Za-z0-9_$]*)(?:=\*\*)?\}/g)) {
    names.push(found[1]);
  }
  return names;
}

/** The exact conditions AUTH_ONLY_NOT_AUTHZ owns. */
export const AUTH_ONLY_CONDITIONS: ReadonlySet<string> = new Set([
  "request.auth != null",
  "request.auth.uid != null",
]);

/** Built-in rules-language functions; calling these is not an opaque call. */
const BUILTIN_CALLS = new Set([
  "get",
  "exists",
  "getAfter",
  "existsAfter",
  "debug",
  "string",
  "int",
  "float",
  "bool",
  "path",
  "timestamp",
  "duration",
  "latlng",
  "math",
]);

export interface ResolvedCondition {
  /** Condition text plus the bodies of every same-file function it calls. */
  text: string;
  /** True when the condition calls a function whose body we cannot see. */
  hasUnresolvedCall: boolean;
}

/**
 * Expand a condition with the bodies of functions declared in the same
 * file (transitively). Method calls (`.date(...)`) and built-ins are not
 * treated as opaque. Precision rule: if any call remains unresolved, the
 * caller must stay quiet rather than guess.
 */
export function resolveCondition(condition: string, rules: ParsedRules): ResolvedCondition {
  const byName = new Map(rules.functions.map((fn) => [fn.name, fn]));
  const parts = [condition];
  const queue = [condition];
  const visited = new Set<string>();
  let hasUnresolvedCall = false;

  while (queue.length > 0) {
    const chunk = queue.pop()!;
    for (const call of chunk.matchAll(/(?<![.\w$])([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) {
      const name = call[1];
      if (BUILTIN_CALLS.has(name) || visited.has(name)) continue;
      visited.add(name);
      const fn = byName.get(name);
      if (!fn) {
        hasUnresolvedCall = true;
        continue;
      }
      parts.push(fn.body);
      queue.push(fn.body);
    }
  }

  return { text: parts.join("\n"), hasUnresolvedCall };
}

/**
 * Replace calls to same-file functions with their (return) bodies so the
 * constant evaluator can see through them. Params are not substituted: a
 * function that references any runtime state never reduces to a constant, so
 * param values cannot change an openness verdict. Bounded iterations handle
 * transitive calls; unresolved user calls are left in place (the caller's
 * hasUnresolvedCall guard already rejects those).
 */
function inlineUserFunctions(condition: string, rules: ParsedRules): string {
  const byName = new Map(rules.functions.map((fn) => [fn.name, fn]));
  let expr = condition;
  for (let i = 0; i < 10; i++) {
    let changed = false;
    expr = expr.replace(/(?<![.\w$])([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)/g, (full, name) => {
      if (BUILTIN_CALLS.has(name)) return full;
      const fn = byName.get(name);
      if (!fn) return full;
      changed = true;
      const body = fn.body
        .replace(/^\s*return\b\s*/, "")
        .replace(/;\s*$/, "")
        .trim();
      return `(${body})`;
    });
    if (!changed) break;
  }
  return expr;
}
