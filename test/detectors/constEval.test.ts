import { describe, expect, it } from "vitest";
import { evaluateCondition, isProvablyTrue } from "../../src/detectors/constEval.js";

describe("isProvablyTrue", () => {
  const provablyTrue = [
    "true",
    "(true)",
    "1 == 1",
    "!false",
    "!!true",
    "true && true",
    "false || true",
    "'admin' == 'admin'",
    "2 > 1",
    "1 + 1 == 2",
    "true || request.auth != null",
    "request.auth != null || true",
    "isAdmin() || 1 == 1",
  ];

  const notProvable = [
    "false",
    "1 == 2",
    "'a' == 'b'",
    "request.auth != null",
    "request.auth != null || isAdmin()",
    "request.auth != null && request.auth.uid == userId",
    "true && request.auth != null",
    "isAdmin()",
    "resource.data.public == true",
    "request.time < timestamp.date(2100, 1, 1)",
    "get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin'",
  ];

  for (const condition of provablyTrue) {
    it(`flags provably-open: ${condition}`, () => {
      expect(isProvablyTrue(condition)).toBe(true);
    });
  }

  for (const condition of notProvable) {
    it(`never flags runtime-dependent or false: ${condition}`, () => {
      expect(isProvablyTrue(condition)).toBe(false);
    });
  }
});

describe("evaluateCondition", () => {
  it("evaluates literal false", () => {
    expect(evaluateCondition("false")).toEqual({ kind: "bool", value: false });
  });

  it("evaluates false || false to false", () => {
    expect(evaluateCondition("false || false")).toEqual({ kind: "bool", value: false });
  });

  it("returns unknown for anything referencing runtime state", () => {
    expect(evaluateCondition("request.auth != null")).toEqual({ kind: "unknown" });
  });

  it("returns unknown for malformed input instead of throwing", () => {
    expect(evaluateCondition("&& ||")).toEqual({ kind: "unknown" });
  });
});
