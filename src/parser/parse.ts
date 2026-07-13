import { lex, type Token } from "./lexer.js";
import type {
  AllowStmt,
  AllowVerb,
  FunctionDecl,
  MatchBlock,
  ParsedRules,
  PathSegment,
} from "./types.js";

const ALLOW_VERBS: ReadonlySet<string> = new Set([
  "read",
  "write",
  "get",
  "list",
  "create",
  "update",
  "delete",
]);

export class ParseError extends Error {
  constructor(
    message: string,
    readonly line: number,
  ) {
    super(`${message} (line ${line})`);
    this.name = "ParseError";
  }
}

class Cursor {
  private i = 0;

  constructor(
    private readonly tokens: Token[],
    readonly source: string,
  ) {}

  peek(offset = 0): Token | undefined {
    return this.tokens[this.i + offset];
  }

  next(): Token {
    const token = this.tokens[this.i];
    if (!token) throw new ParseError("Unexpected end of input", this.lastLine());
    this.i++;
    return token;
  }

  atEnd(): boolean {
    return this.i >= this.tokens.length;
  }

  is(type: Token["type"], value?: string): boolean {
    const token = this.peek();
    return token !== undefined && token.type === type && (value === undefined || token.value === value);
  }

  expect(type: Token["type"], value?: string): Token {
    const token = this.peek();
    if (!token) {
      throw new ParseError(`Expected ${value ?? type} but reached end of input`, this.lastLine());
    }
    if (token.type !== type || (value !== undefined && token.value !== value)) {
      throw new ParseError(`Expected ${value ?? type} but found "${token.value}"`, token.line);
    }
    return this.next();
  }

  lastLine(): number {
    return this.tokens[this.tokens.length - 1]?.line ?? 1;
  }
}

function collapseWhitespace(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/** Parse a firestore.rules source string into an analyzable tree. */
export function parse(source: string): ParsedRules {
  const cursor = new Cursor(lex(source), source);
  const parsed: ParsedRules = {
    rulesVersion: null,
    matches: [],
    allMatches: [],
    functions: [],
    lines: source.split(/\r?\n/),
  };

  while (!cursor.atEnd()) {
    const token = cursor.peek()!;
    if (token.type === "ident" && token.value === "rules_version") {
      cursor.next();
      cursor.expect("op", "=");
      parsed.rulesVersion = cursor.expect("string").value;
      // Firebase tolerates a missing semicolon after the rules_version
      // statement; seen in real-world files (asurity/finance-control-app).
      if (cursor.is("punct", ";")) cursor.next();
    } else if (token.type === "ident" && token.value === "service") {
      cursor.next();
      cursor.expect("ident");
      while (cursor.is("punct", ".")) {
        cursor.next();
        cursor.expect("ident");
      }
      cursor.expect("punct", "{");
      parseBlockBody(cursor, parsed, parsed.matches, "");
    } else if (token.type === "ident" && token.value === "match") {
      // Lenient: allow match blocks without the service wrapper.
      parsed.matches.push(parseMatch(cursor, parsed, ""));
    } else if (token.type === "ident" && token.value === "function") {
      parsed.functions.push(parseFunction(cursor));
    } else {
      throw new ParseError(`Unexpected token "${token.value}"`, token.line);
    }
  }

  const flatten = (block: MatchBlock) => {
    parsed.allMatches.push(block);
    block.children.forEach(flatten);
  };
  parsed.matches.forEach(flatten);

  return parsed;
}

/** Parse statements inside `{ ... }`, consuming the closing brace. */
function parseBlockBody(
  cursor: Cursor,
  parsed: ParsedRules,
  matchesOut: MatchBlock[],
  parentFullPath: string,
  allowsOut?: AllowStmt[],
): void {
  while (!cursor.is("punct", "}")) {
    const token = cursor.peek();
    if (!token) throw new ParseError("Unclosed block: expected }", cursor.lastLine());
    if (token.type === "ident" && token.value === "match") {
      matchesOut.push(parseMatch(cursor, parsed, parentFullPath));
    } else if (token.type === "ident" && token.value === "function") {
      parsed.functions.push(parseFunction(cursor));
    } else if (token.type === "ident" && token.value === "allow" && allowsOut) {
      allowsOut.push(parseAllow(cursor));
    } else {
      throw new ParseError(`Unexpected token "${token.value}" in block`, token.line);
    }
  }
  cursor.expect("punct", "}");
}

function parseMatch(cursor: Cursor, parsed: ParsedRules, parentFullPath: string): MatchBlock {
  const matchToken = cursor.expect("ident", "match");
  const segments: PathSegment[] = [];
  let pathStart = -1;
  let pathEnd = -1;

  while (cursor.is("punct", "/")) {
    const slash = cursor.next();
    if (pathStart === -1) pathStart = slash.start;

    if (cursor.is("punct", "{")) {
      cursor.next();
      const name = cursor.expect("ident").value;
      let kind: PathSegment["kind"] = "variable";
      if (cursor.is("op", "=")) {
        cursor.next();
        cursor.expect("op", "*");
        cursor.expect("op", "*");
        kind = "wildcard";
      }
      const close = cursor.expect("punct", "}");
      segments.push({ kind, name });
      pathEnd = close.end;
    } else if (cursor.is("ident") || cursor.is("number")) {
      // Literal segment. Consume contiguous ident/number/"-" tokens so
      // collection names like "user-profiles" survive.
      let last = cursor.next();
      let name = last.value;
      while (
        (cursor.is("ident") || cursor.is("number") || cursor.is("op", "-")) &&
        cursor.peek()!.start === last.end
      ) {
        last = cursor.next();
        name += last.value;
      }
      segments.push({ kind: "literal", name });
      pathEnd = last.end;
    } else {
      throw new ParseError(
        `Expected a path segment after "/" but found "${cursor.peek()?.value ?? "end of input"}"`,
        cursor.peek()?.line ?? matchToken.line,
      );
    }
  }

  if (segments.length === 0) {
    throw new ParseError("match statement has no path", matchToken.line);
  }

  const path = cursor.source.slice(pathStart, pathEnd);
  const isDocumentsRoot =
    segments.length === 3 &&
    segments[0].kind === "literal" &&
    segments[0].name === "databases" &&
    segments[1].kind === "variable" &&
    segments[2].kind === "literal" &&
    segments[2].name === "documents";
  const fullPath = isDocumentsRoot ? "" : parentFullPath + path;

  const block: MatchBlock = {
    path,
    fullPath,
    segments,
    line: matchToken.line,
    allows: [],
    children: [],
  };

  cursor.expect("punct", "{");
  parseBlockBody(cursor, parsed, block.children, fullPath, block.allows);
  return block;
}

function parseAllow(cursor: Cursor): AllowStmt {
  const allowToken = cursor.expect("ident", "allow");
  const verbs: AllowVerb[] = [];

  for (;;) {
    const verb = cursor.expect("ident");
    if (!ALLOW_VERBS.has(verb.value)) {
      throw new ParseError(`Unknown allow verb "${verb.value}"`, verb.line);
    }
    verbs.push(verb.value as AllowVerb);
    if (!cursor.is("punct", ",")) break;
    cursor.next();
  }

  let condition: string | null = null;
  if (cursor.is("punct", ":")) {
    cursor.next();
    cursor.expect("ident", "if");

    const first = cursor.peek();
    let last: Token | undefined;
    let depth = 0;
    while (!cursor.atEnd()) {
      const token = cursor.peek()!;
      if (token.type === "punct") {
        if (token.value === "(" || token.value === "[") depth++;
        else if (token.value === ")" || token.value === "]") {
          depth--;
          if (depth < 0) {
            throw new ParseError("Expected ; to end allow statement", token.line);
          }
        } else if (token.value === "{") {
          depth++;
        } else if (token.value === "}") {
          // At depth 0 this is the enclosing block closing: the Firestore
          // compiler tolerates a final allow without a trailing semicolon,
          // so real-world rules files do too. Leave the brace unconsumed.
          if (depth === 0) break;
          depth--;
        } else if (token.value === ";" && depth === 0) {
          break;
        }
      }
      last = cursor.next();
    }
    if (!first || !last) {
      throw new ParseError("allow statement has an empty condition", allowToken.line);
    }
    condition = collapseWhitespace(cursor.source.slice(first.start, last.end));
  }

  // Statement terminator: `;`, or the enclosing block's `}` (tolerated).
  if (cursor.is("punct", ";")) {
    cursor.next();
  } else if (!cursor.is("punct", "}")) {
    throw new ParseError("Expected ; to end allow statement", cursor.peek()?.line ?? allowToken.line);
  }
  return { verbs, condition, line: allowToken.line };
}

function parseFunction(cursor: Cursor): FunctionDecl {
  const fnToken = cursor.expect("ident", "function");
  const name = cursor.expect("ident").value;
  const params: string[] = [];

  cursor.expect("punct", "(");
  while (!cursor.is("punct", ")")) {
    params.push(cursor.expect("ident").value);
    if (cursor.is("punct", ",")) cursor.next();
  }
  cursor.expect("punct", ")");

  const open = cursor.expect("punct", "{");
  let depth = 1;
  let bodyEnd = open.end;
  while (depth > 0) {
    const token = cursor.next();
    if (token.type === "punct" && token.value === "{") depth++;
    else if (token.type === "punct" && token.value === "}") {
      depth--;
      if (depth === 0) {
        bodyEnd = token.start;
        break;
      }
    }
  }

  return {
    name,
    params,
    body: cursor.source.slice(open.end, bodyEnd).trim(),
    line: fnToken.line,
  };
}
