import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";

describe("PUBLIC_READ (calibrated: low severity, deliberate-public-content suppression)", () => {
  it("flags an open read at LOW severity when the block also has live writes", () => {
    const report = scan(
      "match /a/{id} {\n  allow read: if true;\n  allow write: if request.auth.uid == id;\n}",
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ id: "PUBLIC_READ", severity: "low", line: 2 });
  });

  it("suppresses an open read when writes in the block are locked with if false", () => {
    const report = scan("match /blog/{post} {\n  allow read: if true;\n  allow write: if false;\n}");
    expect(report.findings).toEqual([]);
  });

  it("suppresses an open read when the block has no write allows at all", () => {
    const report = scan("match /a/{id} {\n  allow get, list: if 1 == 1;\n}");
    expect(report.findings).toEqual([]);
  });

  it("still fires when any write allow in the block is live", () => {
    const report = scan(
      "match /a/{id} {\n  allow read;\n  allow delete: if false;\n  allow create: if request.auth.uid == request.resource.data.ownerId;\n}",
    );
    expect(report.findings.map((f) => f.id)).toEqual(["PUBLIC_READ"]);
  });

  it("stays quiet on a runtime-scoped read", () => {
    const report = scan(
      "match /a/{id} {\n  allow read: if request.auth != null && request.auth.uid == id;\n}",
    );
    expect(report.findings).toEqual([]);
  });

  it("leaves open reads inside recursive wildcard matches to RECURSIVE_WILDCARD_OPEN", () => {
    const report = scan("match /{document=**} {\n  allow read: if true;\n  allow write: if true;\n}");
    expect(report.findings.every((f) => f.id === "RECURSIVE_WILDCARD_OPEN")).toBe(true);
  });
});
