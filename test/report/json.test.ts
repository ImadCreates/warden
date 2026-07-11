import { describe, expect, it } from "vitest";
import { renderJson } from "../../src/report/json.js";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";

describe("json reporter", () => {
  it("round-trips the report exactly", () => {
    const report = scan(fixture("open-readwrite.rules"));
    expect(JSON.parse(renderJson(report))).toEqual(report);
  });
});
