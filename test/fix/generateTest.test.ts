import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";
import { generateTest } from "../../src/fix/generateTest.js";
import { fixture } from "../helpers.js";

/** Findings as the CLI produces them: enriched with verbs + suggestion. */
function firstFinding(fixtureName: string) {
  return scan(fixture(fixtureName), { suggestions: true }).findings[0];
}
function findingFrom(rulesText: string) {
  return scan(rulesText, { suggestions: true }).findings[0];
}

/** Segment count of every `doc(db, "…")` path referenced in a generated spec. */
function docPathSegmentCounts(spec: string): number[] {
  return [...spec.matchAll(/doc\([^,]+,\s*"([^"]+)"\)/g)].map(
    (m) => m[1].split("/").filter(Boolean).length,
  );
}

// Issue #4: document paths must be escaped when interpolated into code.
describe("generateTest — path escaping", () => {
  it("escapes a quote in a collection name instead of emitting broken JS", () => {
    const spec = generateTest({
      id: "OPEN_ACCESS",
      severity: "critical",
      path: '/a"b/{id}',
      line: 3,
      message: "m",
      verbs: ["read", "write"],
    });
    expect(spec).toContain('a\\"b'); // escaped
    expect(spec).not.toContain('"a"b'); // never the raw, JS-breaking form
  });
});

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

  // New coverage: the three shapes that hid H1/H2/H3.
  it("emits a read-only spec for AUTH_ONLY_NOT_AUTHZ on a read-only allow", () => {
    expect(generateTest(findingFrom("match /users/{userId} {\n  allow read: if request.auth != null;\n}"))).toMatchSnapshot();
  });

  it("emits a valid-path spec for RECURSIVE_WILDCARD_OPEN under a non-empty prefix", () => {
    expect(generateTest(findingFrom("match /public/{doc=**} {\n  allow read, write: if true;\n}"))).toMatchSnapshot();
  });

  it("emits a vulnerability-exercising spec for UNVALIDATED_WRITE", () => {
    expect(generateTest(firstFinding("unvalidated-write.rules"))).toMatchSnapshot();
  });

  it("uses the rules-unit-testing v3 API", () => {
    const spec = generateTest(firstFinding("open-readwrite.rules"));
    expect(spec).toContain("initializeTestEnvironment");
    expect(spec).toContain("assertFails");
    expect(spec).toContain("assertSucceeds");
    expect(spec).not.toContain("initializeTestApp"); // v2 API must not appear
  });

  it("asserts both denial and legitimate access", () => {
    const spec = generateTest(firstFinding("open-readwrite.rules"));
    expect(spec).toContain("unauthenticatedContext");
    expect(spec).toContain("authenticatedContext");
  });
});

// H2: a read-only finding must assert reads, never writes. (The rules-
// disabled seed setDoc in a tenant spec is not an assertion, so we match
// only assertion-wrapped ops.)
const ASSERTS_WRITE = /assert(?:Fails|Succeeds)\(setDoc/;
const ASSERTS_READ = /assert(?:Fails|Succeeds)\(getDoc/;

describe("generateTest H2 — verb-aware assertions", () => {
  it("a read-only AUTH_ONLY finding asserts getDoc and never a write", () => {
    const finding = findingFrom("match /users/{userId} {\n  allow read: if request.auth != null;\n}");
    expect(finding.id).toBe("AUTH_ONLY_NOT_AUTHZ");
    const spec = generateTest(finding);
    expect(spec).toMatch(ASSERTS_READ);
    expect(spec).not.toMatch(ASSERTS_WRITE);
  });

  it("a read-only MISSING_TENANCY finding asserts getDoc and never a write", () => {
    const finding = findingFrom(
      "match /leads/{leadId} {\n  allow read: if request.auth != null && request.time > timestamp.date(2020, 1, 1);\n}",
    );
    expect(finding.id).toBe("MISSING_TENANCY");
    const spec = generateTest(finding);
    expect(spec).toMatch(ASSERTS_READ);
    expect(spec).not.toMatch(ASSERTS_WRITE);
  });

  it("a write-only PUBLIC_WRITE finding asserts setDoc and never a read", () => {
    const finding = findingFrom("match /logs/{id} {\n  allow write: if true;\n}");
    expect(finding.id).toBe("PUBLIC_WRITE");
    const spec = generateTest(finding);
    expect(spec).toMatch(ASSERTS_WRITE);
    expect(spec).not.toMatch(ASSERTS_READ);
  });
});

// H3: every generated document path must be a valid (even-segment) Firestore ref.
describe("generateTest H3 — even-segment document paths", () => {
  for (const rules of [
    "match /{document=**} {\n  allow read, write: if true;\n}",
    "match /public/{doc=**} {\n  allow read, write: if true;\n}",
    "match /users/{document=**} {\n  allow read, write: if true;\n}",
    "match /{path=**}/items/{itemId} {\n  allow read;\n  allow write: if false;\n}",
  ]) {
    it(`produces only even-segment doc paths for: ${rules.split("\n")[0]}`, () => {
      const spec = generateTest(findingFrom(rules));
      const counts = docPathSegmentCounts(spec);
      expect(counts.length).toBeGreaterThan(0);
      for (const count of counts) expect(count % 2).toBe(0);
    });
  }
});

// H1: the UNVALIDATED_WRITE spec must exercise the real vulnerability —
// fail-red on the vulnerable rule (the malformed write is permitted) and
// pass-green on the hardened rule (it is denied).
describe("generateTest H1 — UNVALIDATED_WRITE exercises the vulnerability", () => {
  const spec = generateTest(scan(fixture("unvalidated-write.rules"), { suggestions: true }).findings[0]);

  it("asserts the owning tenant is DENIED a tenant-reassigning / unlisted-field write", () => {
    // The differentiating assertion: assertFails on a malformed write by the
    // legitimate tenant. The generic `{ probe: true }` success assertion (which
    // the vulnerable rule permits and the hardened rule denies) must be gone.
    expect(spec).toMatch(/assertFails\(setDoc\([^;]*org-b/);
    expect(spec).not.toMatch(/assertSucceeds\(setDoc\([^;]*probe: true/);
  });
});

// Isolation: two findings on the SAME match path must get different project
// ids, or their generated specs share an emulator namespace and contaminate
// each other (a public read + public write on one collection is the classic
// case — the write strips a field the read then expects). Regression guard for
// the routy-old /waitlist collision found under the emulator.
describe("generateTest — per-finding emulator isolation", () => {
  it("gives two findings on one collection distinct project ids", () => {
    const findings = scan(
      "match /waitlist/{docId} {\n  allow write: if true;\n  allow read: if true;\n}",
      { suggestions: true },
    ).findings;
    expect(findings.length).toBe(2);
    const projectIds = findings.map((f) => {
      const m = generateTest(f).match(/projectId: "([^"]+)"/);
      return m?.[1];
    });
    expect(projectIds[0]).not.toBe(projectIds[1]);
    expect(new Set(projectIds).size).toBe(2);
  });
});

// L1: specs must import their test globals so `npx vitest run` works with no config.
describe("generateTest L1 — explicit test-globals import", () => {
  const spec = generateTest(firstFinding("open-readwrite.rules"));
  it("imports describe/it/beforeAll/afterAll from vitest", () => {
    expect(spec).toMatch(/import \{[^}]*\bdescribe\b[^}]*\} from "vitest"/);
    for (const global of ["describe", "it", "beforeAll", "afterAll"]) {
      expect(spec).toContain(global);
    }
  });
});
