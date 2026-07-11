import { lex, type Token } from "../parser/lexer.js";

/**
 * Constant evaluation of rule conditions, used to decide whether a
 * condition is PROVABLY open. The contract, per the precision-over-recall
 * guardrail:
 *
 * - Only expressions built entirely from literals can evaluate to a value.
 *   Any identifier other than `true`/`false` (request.*, resource.*, path
 *   variables, function calls) evaluates to "unknown".
 * - Unknown never flags. The single exception is `||`: if either side is
 *   provably true, the whole disjunction is true regardless of the other
 *   side, because `||` can only widen access.
 * - Anything unparseable evaluates to "unknown" rather than throwing.
 */
export type ConstValue =
  | { kind: "bool"; value: boolean }
  | { kind: "number"; value: number }
  | { kind: "string"; value: string }
  | { kind: "unknown" };

const UNKNOWN: ConstValue = { kind: "unknown" };
const TRUE: ConstValue = { kind: "bool", value: true };
const FALSE: ConstValue = { kind: "bool", value: false };

function bool(value: boolean): ConstValue {
  return value ? TRUE : FALSE;
}

function isBool(value: ConstValue, expected: boolean): boolean {
  return value.kind === "bool" && value.value === expected;
}

const COMPARISON_OPS = new Set(["==", "!=", "<", "<=", ">", ">="]);

class EvalError extends Error {}

class Cursor {
  private i = 0;
  constructor(private readonly tokens: Token[]) {}

  peek(): Token | undefined {
    return this.tokens[this.i];
  }

  next(): Token {
    const token = this.tokens[this.i];
    if (!token) throw new EvalError("unexpected end of condition");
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
}

export function evaluateCondition(condition: string): ConstValue {
  let tokens: Token[];
  try {
    tokens = lex(condition);
  } catch {
    return UNKNOWN;
  }
  if (tokens.length === 0) return UNKNOWN;

  const cursor = new Cursor(tokens);
  try {
    const value = parseTernary(cursor);
    // Trailing tokens mean we did not understand the whole expression.
    return cursor.atEnd() ? value : UNKNOWN;
  } catch {
    return UNKNOWN;
  }
}

/** True only when the condition provably evaluates to boolean true. */
export function isProvablyTrue(condition: string): boolean {
  return isBool(evaluateCondition(condition), true);
}

function parseTernary(cursor: Cursor): ConstValue {
  const test = parseOr(cursor);
  if (!cursor.is("op", "?")) return test;
  cursor.next();
  const whenTrue = parseTernary(cursor);
  if (!cursor.is("punct", ":")) throw new EvalError("expected : in ternary");
  cursor.next();
  const whenFalse = parseTernary(cursor);
  if (test.kind === "bool") return test.value ? whenTrue : whenFalse;
  if (whenTrue.kind === "bool" && whenFalse.kind === "bool" && whenTrue.value === whenFalse.value) {
    return whenTrue; // both branches agree, the test does not matter
  }
  return UNKNOWN;
}

function parseOr(cursor: Cursor): ConstValue {
  let left = parseAnd(cursor);
  while (cursor.is("op", "||")) {
    cursor.next();
    const right = parseAnd(cursor);
    if (isBool(left, true) || isBool(right, true)) left = TRUE;
    else if (isBool(left, false) && isBool(right, false)) left = FALSE;
    else left = UNKNOWN;
  }
  return left;
}

function parseAnd(cursor: Cursor): ConstValue {
  let left = parseComparison(cursor);
  while (cursor.is("op", "&&")) {
    cursor.next();
    const right = parseComparison(cursor);
    if (isBool(left, false) || isBool(right, false)) left = FALSE;
    else if (isBool(left, true) && isBool(right, true)) left = TRUE;
    else left = UNKNOWN;
  }
  return left;
}

function parseComparison(cursor: Cursor): ConstValue {
  let left = parseAdditive(cursor);
  for (;;) {
    const token = cursor.peek();
    if (token?.type === "op" && COMPARISON_OPS.has(token.value)) {
      cursor.next();
      left = compare(token.value, left, parseAdditive(cursor));
    } else if (token?.type === "ident" && (token.value === "in" || token.value === "is")) {
      cursor.next();
      parseAdditive(cursor);
      left = UNKNOWN; // membership/type tests are runtime facts
    } else {
      return left;
    }
  }
}

function compare(op: string, a: ConstValue, b: ConstValue): ConstValue {
  if (a.kind === "unknown" || b.kind === "unknown") return UNKNOWN;
  if (op === "==") return bool(a.kind === b.kind && a.value === b.value);
  if (op === "!=") return bool(!(a.kind === b.kind && a.value === b.value));
  if (a.kind === "number" && b.kind === "number") {
    switch (op) {
      case "<":
        return bool(a.value < b.value);
      case "<=":
        return bool(a.value <= b.value);
      case ">":
        return bool(a.value > b.value);
      case ">=":
        return bool(a.value >= b.value);
    }
  }
  return UNKNOWN;
}

function parseAdditive(cursor: Cursor): ConstValue {
  let left = parseMultiplicative(cursor);
  while (cursor.is("op", "+") || cursor.is("op", "-")) {
    const op = cursor.next().value;
    const right = parseMultiplicative(cursor);
    left = arithmetic(op, left, right);
  }
  return left;
}

function parseMultiplicative(cursor: Cursor): ConstValue {
  let left = parseUnary(cursor);
  while (cursor.is("op", "*") || cursor.is("op", "%") || cursor.is("punct", "/")) {
    const op = cursor.next().value;
    const right = parseUnary(cursor);
    left = arithmetic(op, left, right);
  }
  return left;
}

function arithmetic(op: string, a: ConstValue, b: ConstValue): ConstValue {
  if (a.kind !== "number" || b.kind !== "number") return UNKNOWN;
  switch (op) {
    case "+":
      return { kind: "number", value: a.value + b.value };
    case "-":
      return { kind: "number", value: a.value - b.value };
    case "*":
      return { kind: "number", value: a.value * b.value };
    case "/":
      return { kind: "number", value: a.value / b.value };
    case "%":
      return { kind: "number", value: a.value % b.value };
  }
  return UNKNOWN;
}

function parseUnary(cursor: Cursor): ConstValue {
  if (cursor.is("op", "!")) {
    cursor.next();
    const value = parseUnary(cursor);
    return value.kind === "bool" ? bool(!value.value) : UNKNOWN;
  }
  if (cursor.is("op", "-")) {
    cursor.next();
    const value = parseUnary(cursor);
    return value.kind === "number" ? { kind: "number", value: -value.value } : UNKNOWN;
  }
  return parsePrimary(cursor);
}

function parsePrimary(cursor: Cursor): ConstValue {
  const token = cursor.peek();
  if (!token) throw new EvalError("expected an operand");

  if (token.type === "number") {
    cursor.next();
    return { kind: "number", value: Number(token.value) };
  }
  if (token.type === "string") {
    cursor.next();
    return { kind: "string", value: token.value };
  }
  if (token.type === "punct" && token.value === "(") {
    cursor.next();
    const value = parseTernary(cursor);
    if (!cursor.is("punct", ")")) throw new EvalError("expected )");
    cursor.next();
    return consumePostfix(cursor) ? UNKNOWN : value;
  }
  if (token.type === "ident") {
    cursor.next();
    const literal = token.value === "true" ? TRUE : token.value === "false" ? FALSE : UNKNOWN;
    // Any postfix chain (member access, call, index) makes it runtime state.
    return consumePostfix(cursor) ? UNKNOWN : literal;
  }
  if (token.type === "punct" && token.value === "/") {
    skipPathLiteral(cursor);
    return UNKNOWN;
  }
  if (token.type === "punct" && (token.value === "[" || token.value === "{")) {
    // List or map literal: skip it whole, treat as opaque.
    skipBalanced(cursor, token.value, token.value === "[" ? "]" : "}");
    consumePostfix(cursor);
    return UNKNOWN;
  }
  throw new EvalError(`unexpected token "${token.value}"`);
}

/** Consume `.name`, `(...)`, `[...]` chains. Returns true if any were consumed. */
function consumePostfix(cursor: Cursor): boolean {
  let consumed = false;
  for (;;) {
    if (cursor.is("punct", ".")) {
      cursor.next();
      const name = cursor.peek();
      if (name?.type !== "ident") throw new EvalError("expected a name after .");
      cursor.next();
      consumed = true;
    } else if (cursor.is("punct", "(")) {
      skipBalanced(cursor, "(", ")");
      consumed = true;
    } else if (cursor.is("punct", "[")) {
      skipBalanced(cursor, "[", "]");
      consumed = true;
    } else {
      return consumed;
    }
  }
}

/** Consume from the opening token through its matching close. */
function skipBalanced(cursor: Cursor, open: string, close: string): void {
  cursor.next(); // opening token
  let depth = 1;
  while (depth > 0) {
    const token = cursor.next();
    if (token.type === "punct" && token.value === open) depth++;
    else if (token.type === "punct" && token.value === close) depth--;
  }
}

/** Consume a path literal like /databases/$(database)/documents/x. */
function skipPathLiteral(cursor: Cursor): void {
  while (cursor.is("punct", "/")) {
    cursor.next();
    const segment = cursor.peek();
    if (segment?.type === "ident") {
      cursor.next();
      if (cursor.is("punct", "(")) skipBalanced(cursor, "(", ")");
    } else if (segment?.type === "punct" && segment.value === "(") {
      skipBalanced(cursor, "(", ")");
    } else {
      throw new EvalError("expected a path segment after /");
    }
  }
}
