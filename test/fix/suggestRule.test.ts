import { describe, expect, it } from "vitest";
import { parse, scan } from "../../src/index.js";
import { suggestRule } from "../../src/fix/suggestRule.js";
import { fixture } from "../helpers.js";

/** Pair each finding with its match block, the way scan() wiring does. */
function suggestionsFor(fixtureName: string): string[] {
  const text = fixture(fixtureName);
  const rules = parse(text);
  const byPath = new Map(rules.allMatches.map((match) => [match.fullPath, match]));
  return scan(text).findings.map((finding) => suggestRule(finding, byPath.get(finding.path)!));
}

describe("suggestRule (snapshot)", () => {
  it("suggests an owner rule for OPEN_ACCESS on a user-keyed path", () => {
    expect(suggestionsFor("open-readwrite.rules")).toMatchSnapshot();
  });

  it("suggests an owner rule for AUTH_ONLY_NOT_AUTHZ", () => {
    expect(suggestionsFor("auth-only.rules")).toMatchSnapshot();
  });

  it("suggests a tenant rule for MISSING_TENANCY", () => {
    expect(suggestionsFor("missing-tenancy.rules")).toMatchSnapshot();
  });

  it("suggests a tenant rule for PUBLIC_WRITE on a non-user path", () => {
    expect(suggestionsFor("public-write.rules")).toMatchSnapshot();
  });

  it("suggests locking the catch-all for RECURSIVE_WILDCARD_OPEN", () => {
    expect(suggestionsFor("wildcard-open.rules")).toMatchSnapshot();
  });

  it("suggests a validation scaffold for UNVALIDATED_WRITE", () => {
    expect(suggestionsFor("unvalidated-write.rules")).toMatchSnapshot();
  });

  it("always leads with the review-before-shipping comment", () => {
    for (const name of ["open-readwrite.rules", "missing-tenancy.rules", "wildcard-open.rules"]) {
      for (const suggestion of suggestionsFor(name)) {
        expect(suggestion).toContain("// Firewarden suggestion, review before shipping");
      }
    }
  });
});

describe("scan with suggestions", () => {
  it("attaches a suggestion to every finding when asked", () => {
    const report = scan(fixture("open-readwrite.rules"), { suggestions: true });
    expect(report.findings[0].suggestion).toContain("request.auth.uid == userId");
  });

  it("leaves findings bare by default so fixture ground truth stays stable", () => {
    const report = scan(fixture("open-readwrite.rules"));
    expect(report.findings[0].suggestion).toBeUndefined();
  });
});
