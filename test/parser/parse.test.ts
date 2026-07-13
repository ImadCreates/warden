import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "../../src/parser/parse.js";

function fixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`../../fixtures/${name}`, import.meta.url)), "utf8");
}

describe("parse: open-readwrite.rules (vulnerable fixture)", () => {
  const rules = parse(fixture("open-readwrite.rules"));

  it("reads rules_version", () => {
    expect(rules.rulesVersion).toBe("2");
  });

  it("finds the documents root match with path and line", () => {
    expect(rules.matches).toHaveLength(1);
    const root = rules.matches[0];
    expect(root.path).toBe("/databases/{database}/documents");
    expect(root.fullPath).toBe("");
    expect(root.line).toBe(3);
  });

  it("finds the nested /users/{userId} match with path, segments, and line", () => {
    const users = rules.matches[0].children[0];
    expect(users.path).toBe("/users/{userId}");
    expect(users.fullPath).toBe("/users/{userId}");
    expect(users.line).toBe(4);
    expect(users.segments).toEqual([
      { kind: "literal", name: "users" },
      { kind: "variable", name: "userId" },
    ]);
  });

  it("parses the allow statement with verbs, condition, and line", () => {
    const users = rules.matches[0].children[0];
    expect(users.allows).toEqual([{ verbs: ["read", "write"], condition: "true", line: 5 }]);
  });

  it("flattens allMatches depth-first", () => {
    expect(rules.allMatches.map((m) => m.fullPath)).toEqual(["", "/users/{userId}"]);
  });
});

describe("parse: users-owner.rules (safe fixture)", () => {
  const rules = parse(fixture("users-owner.rules"));

  it("captures the ownership condition verbatim", () => {
    const users = rules.matches[0].children[0];
    expect(users.allows).toEqual([
      {
        verbs: ["read", "write"],
        condition: "request.auth != null && request.auth.uid == userId",
        line: 5,
      },
    ]);
  });
});

describe("parse: language corners the detectors rely on", () => {
  it("parses the recursive wildcard segment {document=**}", () => {
    const rules = parse(
      [
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    match /{document=**} {",
        "      allow read: if true;",
        "    }",
        "  }",
        "}",
      ].join("\n"),
    );
    const wildcard = rules.matches[0].children[0];
    expect(wildcard.path).toBe("/{document=**}");
    expect(wildcard.fullPath).toBe("/{document=**}");
    expect(wildcard.segments).toEqual([{ kind: "wildcard", name: "document" }]);
    expect(wildcard.allows).toEqual([{ verbs: ["read"], condition: "true", line: 4 }]);
  });

  it("parses an allow with no condition as condition: null", () => {
    const rules = parse("match /things/{id} {\n  allow read;\n}");
    expect(rules.matches[0].allows).toEqual([{ verbs: ["read"], condition: null, line: 2 }]);
  });

  it("splits verb-specific allows and keeps each on its own line", () => {
    const rules = parse(
      "match /posts/{postId} {\n  allow get, list: if true;\n  allow create, update, delete: if request.auth != null;\n}",
    );
    expect(rules.matches[0].allows).toEqual([
      { verbs: ["get", "list"], condition: "true", line: 2 },
      { verbs: ["create", "update", "delete"], condition: "request.auth != null", line: 3 },
    ]);
  });

  it("collapses a multi-line condition into one normalized string", () => {
    const rules = parse(
      "match /orgs/{orgId} {\n  allow read: if request.auth != null\n    && request.auth.token.orgId == orgId;\n}",
    );
    expect(rules.matches[0].allows[0].condition).toBe(
      "request.auth != null && request.auth.token.orgId == orgId",
    );
  });

  it("handles $(...) interpolation and get() calls inside conditions", () => {
    const rules = parse(
      "match /admin/{doc} {\n  allow write: if get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';\n}",
    );
    expect(rules.matches[0].allows[0].condition).toBe(
      "get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin'",
    );
  });

  it("records function declarations without choking on their bodies", () => {
    const rules = parse(
      [
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    function isOwner(userId) {",
        "      return request.auth != null && request.auth.uid == userId;",
        "    }",
        "    match /users/{userId} {",
        "      allow read: if isOwner(userId);",
        "    }",
        "  }",
        "}",
      ].join("\n"),
    );
    expect(rules.functions).toEqual([
      {
        name: "isOwner",
        params: ["userId"],
        body: "return request.auth != null && request.auth.uid == userId;",
        line: 3,
      },
    ]);
    expect(rules.matches[0].children[0].allows[0].condition).toBe("isOwner(userId)");
  });

  it("ignores line and block comments", () => {
    const rules = parse(
      "// header comment\nmatch /a/{id} {\n  /* block\n     comment */\n  allow read: if true; // trailing\n}",
    );
    expect(rules.matches[0].allows).toEqual([{ verbs: ["read"], condition: "true", line: 5 }]);
  });

  it("tolerates a missing semicolon on the last allow before a closing brace", () => {
    // Seen in real-world rules (e.g. CustomerDB): the Firestore compiler
    // accepts a final allow statement without a trailing semicolon.
    const rules = parse("match /orgs/{orgID} {\n  allow get: if request.auth != null\n}");
    expect(rules.matches[0].allows).toEqual([
      { verbs: ["get"], condition: "request.auth != null", line: 2 },
    ]);
  });

  it("tolerates a missing semicolon on a condition-less allow", () => {
    const rules = parse("match /a/{id} {\n  allow read\n}");
    expect(rules.matches[0].allows).toEqual([{ verbs: ["read"], condition: null, line: 2 }]);
  });

  it("tolerates a missing semicolon after rules_version (seen in real-world files)", () => {
    // asurity/finance-control-app ships `rules_version='2'` with no semicolon.
    const rules = parse(
      "rules_version='2'\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /a/{id} {\n      allow read, write: if true;\n    }\n  }\n}",
    );
    expect(rules.rulesVersion).toBe("2");
    expect(rules.allMatches.map((m) => m.fullPath)).toEqual(["", "/a/{id}"]);
  });

  it("parses empty input into an empty tree", () => {
    const rules = parse("");
    expect(rules.matches).toEqual([]);
    expect(rules.allMatches).toEqual([]);
    expect(rules.rulesVersion).toBeNull();
  });
});
