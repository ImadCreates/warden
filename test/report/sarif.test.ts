import { describe, expect, it } from "vitest";
import { renderSarif } from "../../src/report/sarif.js";
import { scan } from "../../src/index.js";
import { fixture } from "../helpers.js";

describe("sarif reporter", () => {
  const report = scan(fixture("open-readwrite.rules"));
  const sarif = JSON.parse(renderSarif(report, "firestore.rules"));

  it("emits SARIF 2.1.0", () => {
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-2.1.0");
  });

  it("declares the firewarden driver with all registered rules", () => {
    const driver = sarif.runs[0].tool.driver;
    expect(driver.name).toBe("firewarden");
    const ruleIds = driver.rules.map((rule: { id: string }) => rule.id);
    expect(ruleIds).toContain("OPEN_ACCESS");
    expect(ruleIds).toContain("RECURSIVE_WILDCARD_OPEN");
    expect(ruleIds).toHaveLength(7);
  });

  it("maps findings to results with ruleId, level, and location", () => {
    const result = sarif.runs[0].results[0];
    expect(result.ruleId).toBe("OPEN_ACCESS");
    expect(result.level).toBe("error");
    expect(result.message.text).toContain("read and write");
    expect(result.locations[0].physicalLocation.artifactLocation.uri).toBe("firestore.rules");
    expect(result.locations[0].physicalLocation.region.startLine).toBe(5);
  });

  it("maps severity to SARIF levels (critical/high=error, medium=warning, low=note)", () => {
    const medium = scan(fixture("unvalidated-write.rules"));
    const mediumSarif = JSON.parse(renderSarif(medium, "f.rules"));
    expect(mediumSarif.runs[0].results[0].level).toBe("warning");
  });

  it("normalizes Windows path separators in the artifact URI", () => {
    const windowsPath = JSON.parse(renderSarif(report, "rules\\firestore.rules"));
    expect(windowsPath.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      "rules/firestore.rules",
    );
  });
});
