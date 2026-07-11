import type { ParsedRules } from "./types.js";

/**
 * M0 stub. The real parser lands in M1, driven by the fixture tests in
 * test/parser/parse.test.ts.
 */
export function parse(source: string): ParsedRules {
  return {
    rulesVersion: null,
    matches: [],
    allMatches: [],
    functions: [],
    lines: source.split(/\r?\n/),
  };
}
