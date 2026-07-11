import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("AUTH_ONLY_NOT_AUTHZ (calibrated: medium severity, user-key leaf rule)", () => {
  it("flags auth-only access on a top-level user collection at medium", () => {
    const report = scan("match /users/{userId} {\n  allow read: if request.auth != null;\n}");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "AUTH_ONLY_NOT_AUTHZ", severity: "medium" });
  });

  it("flags the request.auth.uid != null variant", () => {
    const report = scan("match /users/{uid} {\n  allow read: if request.auth.uid != null;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["AUTH_ONLY_NOT_AUTHZ"]);
  });

  it("flags auth-only access on a recursive wildcard (any signed-in user reads the whole database)", () => {
    const report = scan("match /{document=**} {\n  allow read: if request.auth != null;\n}");
    expect(report.findings.map((f) => f.id)).toEqual(["AUTH_ONLY_NOT_AUTHZ"]);
  });

  it("stays silent on a leaf subcollection whose parent id is not a user key (broadcast data)", () => {
    const report = scan(
      "match /prefectures/{prefectureId} {\n  allow read, write: if false;\n  match /denormalizedForAppAccess/{prefectureId} {\n    allow read: if request.auth.uid != null;\n    allow write: if false;\n  }\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("still fires on a leaf subcollection under a user-keyed parent", () => {
    const report = scan(
      "match /users/{userId} {\n  match /notes/{noteId} {\n    allow read: if request.auth != null;\n  }\n}",
    );
    expect(report.findings.map((f) => f.id)).toEqual(["AUTH_ONLY_NOT_AUTHZ"]);
  });

  it("skips singleton documents with a literal path (no id variable to scope by)", () => {
    const report = scan("match /config/settings {\n  allow read: if request.auth != null;\n}");
    expect(report.findings).toEqual([]);
  });

  it("stays quiet when an ownership check accompanies the auth check", () => {
    const report = scan(
      "match /users/{userId} {\n  allow read: if request.auth != null && request.auth.uid == userId;\n}",
    );
    expect(report.findings).toEqual([]);
  });
});
