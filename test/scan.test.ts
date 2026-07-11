import { describe, expect, it } from "vitest";
import { scan } from "../src/index.js";

describe("scan (public API)", () => {
  it("returns an empty report for empty rules", () => {
    expect(scan("")).toEqual({
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0 },
    });
  });
});
