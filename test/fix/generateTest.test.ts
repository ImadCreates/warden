import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";
import { generateTest } from "../../src/fix/generateTest.js";
import { fixture } from "../helpers.js";

function firstFinding(fixtureName: string) {
  return scan(fixture(fixtureName)).findings[0];
}

describe("generateTest (snapshot)", () => {
  it("emits an owner-flavored spec for OPEN_ACCESS on a user-keyed path", () => {
    expect(generateTest(firstFinding("open-readwrite.rules"))).toMatchSnapshot();
  });

  it("emits a tenant-flavored spec for MISSING_TENANCY", () => {
    expect(generateTest(firstFinding("missing-tenancy.rules"))).toMatchSnapshot();
  });

  it("emits a lockdown spec for RECURSIVE_WILDCARD_OPEN", () => {
    expect(generateTest(firstFinding("wildcard-open.rules"))).toMatchSnapshot();
  });

  it("uses the rules-unit-testing v3 API", () => {
    const spec = generateTest(firstFinding("open-readwrite.rules"));
    expect(spec).toContain("initializeTestEnvironment");
    expect(spec).toContain("assertFails");
    expect(spec).toContain("assertSucceeds");
    expect(spec).not.toContain("initializeTestApp"); // v2 API must not appear
  });

  it("asserts both denial and legitimate access", () => {
    const spec = generateTest(firstFinding("auth-only.rules"));
    expect(spec).toContain("unauthenticatedContext");
    expect(spec).toContain("authenticatedContext");
  });
});
