import type { Report } from "../detectors/types.js";

export function renderJson(report: Report): string {
  return JSON.stringify(report, null, 2);
}
