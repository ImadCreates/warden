import type { ParsedRules } from "../parser/types.js";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  /** e.g. "OPEN_ACCESS" */
  id: string;
  severity: Severity;
  /** Matched document path, e.g. "/users/{userId}". */
  path: string;
  /** 1-based line in the rules file. */
  line: number;
  /** Plain-English why it is dangerous. */
  message: string;
  /** Hardened rule text. */
  suggestion?: string;
}

export interface Report {
  findings: Finding[];
  summary: Record<Severity, number>;
}

export interface Detector {
  id: string;
  severity: Severity;
  /** One-line rule description, surfaced in SARIF output. */
  description?: string;
  run(rules: ParsedRules): Finding[];
}
