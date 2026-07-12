import type { AllowVerb, ParsedRules } from "../parser/types.js";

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
  /**
   * Verbs of the offending allow statement. Attached only when scan is
   * asked to enrich findings for fix output (see ScanOptions.suggestions);
   * the default report shape omits it so machine consumers and fixtures
   * stay stable.
   */
  verbs?: AllowVerb[];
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
