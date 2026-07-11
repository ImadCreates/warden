# Warden — Agent Build Spec

Working name: **Warden** (rename freely; CLI command `warden`, package `warden`).
This document is the single source of truth for an autonomous coding agent (Fable / Cursor / Claude Code). Build strictly against it, one milestone at a time, test-first. Do not skip tests.

---

## 1. What we are building

A command-line tool that scans backend security rules for AI-built apps, finds the patterns that leak data, and generates both the hardened rule and the test that proves the fix.

v0 targets **Firebase Firestore security rules**. Supabase RLS is roadmap, not v0.

One-line pitch: "Warden catches the open database rules that leak data in Firebase and Supabase apps, then writes the fix and the test."

Why it exists: the dominant cause of data exposure in fast-built apps is over-permissive access rules (`allow read, write: if true`, missing tenant isolation, authentication mistaken for authorization). Existing scanners are Supabase-skewed and stop at "finding." Warden finds, fixes, and proves.

## 2. Who uses it

Firebase and Supabase developers, indie hackers, and small teams who shipped fast. Runs locally in seconds and in CI on every push.

## 3. v0 scope

In scope:
- Parse a `firestore.rules` file into an analyzable structure (match blocks, allow statements, conditions, line numbers).
- Run a set of detectors over it.
- Report findings: pretty terminal output, JSON, and SARIF (for GitHub code scanning).
- Generate a suggested hardened rule per finding.
- Generate a `@firebase/rules-unit-testing` test per finding that fails on the vulnerable rule and passes on the hardened one.
- Ship as an npm CLI and a GitHub Action.

Out of scope for v0 (roadmap, do not build yet):
- Supabase RLS scanning.
- Live probing of a running project with the anon key.
- Web dashboard / UI.
- Auto-applying fixes to the user's file (we suggest, we do not overwrite in v0).

## 4. Tech stack

- Language: TypeScript, Node 20+.
- CLI framework: `commander`.
- Test runner: `vitest`.
- Terminal styling: `picocolors` (no heavy deps).
- Distribution: npm package with a `bin`, plus a `action.yml` GitHub Action wrapper.
- No parser generator. The Firestore rules language is small; use a purpose-built lexer + structural matcher. A full grammar is a non-goal.

Rationale: every detector is a pure function over a parsed structure, so the whole thing is unit-testable with fixture files. That is what makes this buildable autonomously with a tight red/green loop.

## 5. Architecture and file tree

```
warden/
  package.json
  tsconfig.json
  vitest.config.ts
  action.yml                     # GitHub Action wrapper
  README.md
  src/
    cli.ts                       # commander entry, `warden scan <path>`
    index.ts                     # public API: scan(rulesText) => Report
    parser/
      lexer.ts                   # tokenize firestore.rules
      parse.ts                   # -> RuleTree { matches[], allows[], lines }
      types.ts                   # ParsedRules, MatchBlock, AllowStmt
    detectors/
      types.ts                   # Detector, Finding, Severity
      registry.ts                # ordered list of all detectors
      openAccess.ts
      publicRead.ts
      publicWrite.ts
      authOnlyNotAuthz.ts
      missingTenancy.ts
      unvalidatedWrite.ts
      recursiveWildcardOpen.ts
    report/
      pretty.ts                  # terminal report
      json.ts
      sarif.ts
    fix/
      suggestRule.ts             # heuristic hardened-rule generator
      generateTest.ts            # emit rules-unit-testing spec
  fixtures/
    <name>.rules                 # vulnerable and safe sample rules
    <name>.expected.json         # expected findings for that fixture
  test/                          # vitest specs mirror src/
```

Core types (define these first, in `detectors/types.ts` and `parser/types.ts`):

```ts
export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  id: string;              // e.g. "OPEN_ACCESS"
  severity: Severity;
  path: string;            // matched document path, e.g. "/users/{userId}"
  line: number;            // 1-based line in the rules file
  message: string;         // plain-English why it is dangerous
  suggestion?: string;     // hardened rule text
}

export interface Report {
  findings: Finding[];
  summary: Record<Severity, number>;
}

export interface Detector {
  id: string;
  severity: Severity;
  run(rules: ParsedRules): Finding[];
}
```

## 6. Detectors (v0 set)

Each detector is one file, one pure function, one test spec with at least one vulnerable fixture and one safe fixture.

1. **OPEN_ACCESS** (critical): an `allow` with `if true`, or an allow with no condition, covering `read, write` (or `read`+`write`). The `if true` disables all access control.
2. **PUBLIC_WRITE** (critical): `write`, `create`, `update`, or `delete` allowed with `if true` or no condition.
3. **PUBLIC_READ** (high): `read`, `get`, or `list` allowed with `if true` or no condition.
4. **RECURSIVE_WILDCARD_OPEN** (critical): a `match /{document=**}` block with any permissive allow. Flags blanket rules that cover the whole database.
5. **AUTH_ONLY_NOT_AUTHZ** (high): condition is only `request.auth != null` (authentication) on a document-scoped match that has an id variable (e.g. `/users/{userId}`), with no ownership or tenancy check. Authenticated is not authorized. Any logged-in user can read anyone's doc.
6. **MISSING_TENANCY** (high): a collection match whose allow condition never references the path id variable, an owner field (`request.auth.uid == ...`), or an org/tenant field (`resource.data.orgId`, `request.auth.token.orgId`). This is the multi-tenant leak: one customer can read another customer's rows.
7. **UNVALIDATED_WRITE** (medium): `write`/`create`/`update` permitted without any shape or field validation (`request.resource.data.keys().hasOnly([...])` or per-field type checks absent).

Detector authoring rules:
- Pure function, no IO.
- Return one Finding per offending allow statement, with correct `line`.
- Prefer false negatives over false positives in v0. If unsure, do not flag. Noise kills adoption.

## 7. TDD contract (the loop the agent runs)

For every detector: create a vulnerable fixture, a safe fixture, and an `.expected.json`. `vitest` loads the fixture, runs the detector (or full `scan`), and deep-equals the findings against expected. The agent iterates until green, then moves to the next detector.

Concrete first target (build this exact case first, milestone M1+M2):

`fixtures/open-readwrite.rules`
```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if true;
    }
  }
}
```

`fixtures/open-readwrite.expected.json`
```json
{
  "findings": [
    {
      "id": "OPEN_ACCESS",
      "severity": "critical",
      "path": "/users/{userId}",
      "line": 5,
      "message": "This rule lets any client, signed in or not, read and write every document under /users. `if true` disables all access control."
    }
  ],
  "summary": { "critical": 1, "high": 0, "medium": 0, "low": 0 }
}
```

`fixtures/users-owner.rules` (safe, must produce zero findings)
```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
```

When both pass, the parser and the OPEN_ACCESS detector are real. Repeat the pattern for detectors 2 through 7.

## 8. Fix and test generation

`suggestRule(finding, matchBlock)` returns hardened rule text using heuristics keyed by the match path shape:
- Path ends in an id that looks like a user (`/users/{userId}`, `/{uid}`): suggest `if request.auth != null && request.auth.uid == userId;`.
- Path has a parent tenant segment or the collection carries an org field: suggest `if request.auth != null && resource.data.orgId == request.auth.token.orgId;`.
- Write without validation: append a `hasOnly([...])` scaffold listing the fields seen in the fixture, for the developer to fill in.
- Always emit a comment above the suggestion: `// Warden suggestion, review before shipping`.

`generateTest(finding)` emits a `@firebase/rules-unit-testing` spec (v3 API: `initializeTestEnvironment`, `assertFails`, `assertSucceeds`) that:
- asserts an unauthenticated or wrong-tenant client is denied,
- asserts the legitimate owner is allowed.

Generated tests are written to `warden-tests/` in the user's project, never executed by Warden itself.

## 9. Output formats

- **pretty** (default): grouped by severity, colorized, file:line, message, and the suggested fix. End with a one-line summary and a non-zero exit code if any finding is `high` or `critical` (so CI fails).
- **json**: `--format json` prints the `Report`.
- **sarif**: `--format sarif` prints SARIF 2.1.0 so GitHub code scanning renders findings inline on PRs.

CLI surface:
```
warden scan <path-to-rules>        # default pretty
warden scan <path> --format json
warden scan <path> --format sarif
warden scan <path> --min-severity high   # only fail CI above a threshold
```

## 10. Milestones and acceptance criteria

- **M0 Scaffold**: repo builds, `warden --help` works, `vitest` runs an empty green suite, CI runs on push. Done when `npm test` and `npm run build` pass in a fresh clone.
- **M1 Parser**: `parse()` turns the two fixtures above into a structure with correct match paths, allow verbs, conditions, and line numbers. Done when parser unit tests pass.
- **M2 First detector**: OPEN_ACCESS passes the concrete first target in section 7 (vulnerable flags, safe is clean).
- **M3 Detector set**: detectors 2 through 7 each have vulnerable + safe fixtures and pass.
- **M4 Reporters**: pretty, json, sarif all covered by tests; exit codes correct.
- **M5 Fix + test gen**: `suggestRule` and `generateTest` covered by snapshot tests. README finished with real example output. Ship.

Each milestone is a PR. Do not open the next until the current is green.

## 11. Non-goals / guardrails

- Do not overwrite the user's rules file.
- Do not add network calls in v0.
- Do not add a web UI.
- Keep dependencies minimal (commander, picocolors, vitest, and the rules-unit-testing peer for generated tests only).
- Optimize detectors for precision over recall. A tool that cries wolf gets uninstalled.

## 12. How to drive this autonomously

Work milestone by milestone. For each detector: write the fixture and expected JSON first, run `vitest --watch`, implement until green, commit, move on. After M3, run Warden against three real public `firestore.rules` files found on GitHub and hand-check that findings are true positives before building M4. That real-world pass is the only manual review that matters; everything else is the test suite.
