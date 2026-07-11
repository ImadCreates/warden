import pc from "picocolors";
import type { Report, Severity } from "../detectors/types.js";
import { SEVERITY_ORDER } from "./severity.js";

const SEVERITY_COLOR: Record<Severity, (text: string) => string> = {
  critical: pc.red,
  high: pc.magenta,
  medium: pc.yellow,
  low: pc.cyan,
};

export function renderPretty(report: Report, filePath: string): string {
  if (report.findings.length === 0) {
    return `${pc.green("✔")} ${filePath} — no findings\n`;
  }

  const lines: string[] = [];
  const total = report.findings.length;
  lines.push(`${pc.bold(filePath)} — ${total} finding${total === 1 ? "" : "s"}`);

  for (const severity of SEVERITY_ORDER) {
    const group = report.findings.filter((finding) => finding.severity === severity);
    if (group.length === 0) continue;
    lines.push("");
    lines.push(SEVERITY_COLOR[severity](pc.bold(severity.toUpperCase())));
    for (const finding of group) {
      lines.push(`  ${pc.bold(`${filePath}:${finding.line}`)}  ${finding.id}  ${pc.dim(finding.path)}`);
      lines.push(`    ${finding.message}`);
      if (finding.suggestion) {
        lines.push(`    ${pc.dim("Suggested fix:")}`);
        for (const suggestionLine of finding.suggestion.split("\n")) {
          lines.push(`      ${suggestionLine}`);
        }
      }
    }
  }

  lines.push("");
  lines.push(SEVERITY_ORDER.map((severity) => `${report.summary[severity]} ${severity}`).join(", "));
  return lines.join("\n") + "\n";
}
