export type AllowVerb =
  | "read"
  | "write"
  | "get"
  | "list"
  | "create"
  | "update"
  | "delete";

export interface AllowStmt {
  verbs: AllowVerb[];
  /**
   * Raw condition text after `if`, whitespace collapsed to single spaces.
   * Null when the allow statement has no `if` clause (which Firestore
   * treats as `if true`).
   */
  condition: string | null;
  /** 1-based line of the `allow` keyword. */
  line: number;
}

export interface PathSegment {
  /** `wildcard` is the recursive form `{name=**}`. */
  kind: "literal" | "variable" | "wildcard";
  name: string;
}

export interface MatchBlock {
  /** Path as written in the source, e.g. "/users/{userId}". */
  path: string;
  /**
   * Path resolved from the documents root, e.g. "/users/{userId}" for a
   * match nested under /databases/{database}/documents. Empty string for
   * the documents wrapper itself.
   */
  fullPath: string;
  segments: PathSegment[];
  /** 1-based line of the `match` keyword. */
  line: number;
  allows: AllowStmt[];
  children: MatchBlock[];
}

export interface FunctionDecl {
  name: string;
  params: string[];
  /** Raw body text between the braces, trimmed. */
  body: string;
  line: number;
}

export interface ParsedRules {
  rulesVersion: string | null;
  /** Top-level match blocks (the tree). */
  matches: MatchBlock[];
  /** Depth-first flattening of every match block, for detector convenience. */
  allMatches: MatchBlock[];
  functions: FunctionDecl[];
  /** Source split into lines, for reporters that quote context. */
  lines: string[];
}
