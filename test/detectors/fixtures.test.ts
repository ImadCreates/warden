import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";

// Every .rules fixture must have a matching .expected.json, and the full
// scan (all detectors) must deep-equal it. Running the whole registry over
// every fixture is what proves the dedup ladder: one finding per root
// cause, never several detectors piling onto one line.
//
// fixtures/realworld/ holds byte-identical captures of real apps' rules
// files with hand-verified expected outputs — permanent ground truth for
// precision calibration. See fixtures/realworld/README.md.
function ruleNames(subdir: string): string[] {
  const dir = fileURLToPath(new URL(`../../fixtures/${subdir}`, import.meta.url));
  return readdirSync(dir)
    .filter((file) => file.endsWith(".rules"))
    .map((file) => subdir + file.replace(/\.rules$/, ""))
    .sort();
}

const names = [...ruleNames(""), ...ruleNames("realworld/")];

describe("fixture contract (full scan vs expected.json)", () => {
  it("discovers fixtures in both fixture directories", () => {
    expect(names.length).toBeGreaterThan(16);
    expect(names.some((name) => name.startsWith("realworld/"))).toBe(true);
  });

  for (const name of names) {
    it(`${name}.rules produces exactly ${name}.expected.json`, () => {
      const report = scan(fixture(`${name}.rules`));
      const expected = JSON.parse(fixture(`${name}.expected.json`));
      expect(report).toEqual(expected);
    });
  }
});
