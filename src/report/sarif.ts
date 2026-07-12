import type { Report, Severity } from "../detectors/types.js";
import { detectors } from "../detectors/registry.js";

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/** SARIF 2.1.0, consumable by GitHub code scanning. */
export function renderSarif(report: Report, filePath: string): string {
  const uri = filePath.replace(/\\/g, "/");
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "firewarden",
            informationUri: "https://github.com/ImadCreates/firewarden",
            version: "0.1.0",
            rules: detectors.map((detector) => ({
              id: detector.id,
              name: detector.id,
              shortDescription: { text: detector.description ?? detector.id },
              defaultConfiguration: { level: sarifLevel(detector.severity) },
            })),
          },
        },
        results: report.findings.map((finding) => ({
          ruleId: finding.id,
          level: sarifLevel(finding.severity),
          message: { text: finding.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri },
                region: { startLine: finding.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
