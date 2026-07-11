import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";

// Every .rules fixture must have a matching .expected.json, and the full
// scan (all detectors) must deep-equal it. Running the whole registry over
// every fixture is what proves the dedup ladder: one finding per root
// cause, never several detectors piling onto one line.
const fixturesDir = fileURLToPath(new URL("../../fixtures", import.meta.url));
const names = readdirSync(fixturesDir)
  .filter((file) => file.endsWith(".rules"))
  .map((file) => file.replace(/\.rules$/, ""))
  .sort();

describe("fixture contract (full scan vs expected.json)", () => {
  it("discovers fixtures", () => {
    expect(names.length).toBeGreaterThan(0);
  });

  for (const name of names) {
    it(`${name}.rules produces exactly ${name}.expected.json`, () => {
      const report = scan(fixture(`${name}.rules`));
      const expected = JSON.parse(fixture(`${name}.expected.json`));
      expect(report).toEqual(expected);
    });
  }
});
