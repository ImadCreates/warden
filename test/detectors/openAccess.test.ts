import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";

const FIXTURES = ["open-readwrite", "users-owner", "open-tautologies", "safe-runtime-or"];

describe("OPEN_ACCESS (fixture contract)", () => {
  for (const name of FIXTURES) {
    it(`${name}.rules produces exactly ${name}.expected.json`, () => {
      const report = scan(fixture(`${name}.rules`));
      const expected = JSON.parse(fixture(`${name}.expected.json`));
      expect(report).toEqual(expected);
    });
  }

  it("uses a distinct message for an allow with no condition", () => {
    const report = scan("match /things/{id} {\n  allow read, write;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      id: "OPEN_ACCESS",
      severity: "critical",
      path: "/things/{id}",
      line: 2,
    });
    expect(report.findings[0].message).toContain("no condition");
  });

  it("does not flag read-only or write-only open allows (those belong to PUBLIC_READ/PUBLIC_WRITE)", () => {
    const report = scan(
      "match /a/{id} {\n  allow read: if true;\n}\nmatch /b/{id} {\n  allow write: if true;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
