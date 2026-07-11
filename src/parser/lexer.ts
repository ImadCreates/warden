export type TokenType = "ident" | "string" | "number" | "punct" | "op";

export interface Token {
  type: TokenType;
  value: string;
  /** 1-based line the token starts on. */
  line: number;
  /** Offset of the token's first character in the source. */
  start: number;
  /** Offset one past the token's last character. */
  end: number;
}

const TWO_CHAR_OPS = new Set(["==", "!=", "<=", ">=", "&&", "||"]);
const ONE_CHAR_OPS = new Set(["=", "<", ">", "+", "-", "*", "%", "!", "?"]);
const PUNCT = new Set(["{", "}", "(", ")", "[", "]", ",", ";", ":", ".", "/"]);

const IDENT_START = /[A-Za-z_$]/;
const IDENT_PART = /[A-Za-z0-9_$]/;

export class LexError extends Error {
  constructor(
    message: string,
    readonly line: number,
  ) {
    super(`${message} (line ${line})`);
    this.name = "LexError";
  }
}

export function lex(source: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;

  while (i < source.length) {
    const ch = source[i];

    if (ch === "\n") {
      line++;
      i++;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      continue;
    }

    if (ch === "/" && source[i + 1] === "/") {
      while (i < source.length && source[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") line++;
        i++;
      }
      if (i >= source.length) throw new LexError("Unterminated block comment", line);
      i += 2;
      continue;
    }

    if (ch === "'" || ch === '"') {
      const start = i;
      const startLine = line;
      i++;
      let value = "";
      while (i < source.length && source[i] !== ch) {
        if (source[i] === "\\") {
          value += source[i + 1] ?? "";
          i += 2;
          continue;
        }
        if (source[i] === "\n") line++;
        value += source[i];
        i++;
      }
      if (i >= source.length) throw new LexError("Unterminated string", startLine);
      i++;
      tokens.push({ type: "string", value, line: startLine, start, end: i });
      continue;
    }

    if (ch >= "0" && ch <= "9") {
      const start = i;
      while (i < source.length && /[0-9.]/.test(source[i])) i++;
      tokens.push({ type: "number", value: source.slice(start, i), line, start, end: i });
      continue;
    }

    if (IDENT_START.test(ch)) {
      const start = i;
      while (i < source.length && IDENT_PART.test(source[i])) i++;
      tokens.push({ type: "ident", value: source.slice(start, i), line, start, end: i });
      continue;
    }

    const two = source.slice(i, i + 2);
    if (TWO_CHAR_OPS.has(two)) {
      tokens.push({ type: "op", value: two, line, start: i, end: i + 2 });
      i += 2;
      continue;
    }
    if (PUNCT.has(ch)) {
      tokens.push({ type: "punct", value: ch, line, start: i, end: i + 1 });
      i++;
      continue;
    }
    if (ONE_CHAR_OPS.has(ch)) {
      tokens.push({ type: "op", value: ch, line, start: i, end: i + 1 });
      i++;
      continue;
    }

    throw new LexError(`Unexpected character ${JSON.stringify(ch)}`, line);
  }

  return tokens;
}
