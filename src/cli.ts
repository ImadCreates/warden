#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { Command, Option } from "commander";
import { scan } from "./index.js";
import { renderJson } from "./report/json.js";
import { renderPretty } from "./report/pretty.js";
import { renderSarif } from "./report/sarif.js";
import { shouldFail } from "./report/severity.js";
import type { Report, Severity } from "./detectors/types.js";

const program = new Command();

program
  .name("warden")
  .description("Scan Firebase Firestore security rules for insecure patterns.")
  .version("0.1.0");

program
  .command("scan")
  .description("Scan a firestore.rules file and report findings")
  .argument("<path>", "path to a firestore.rules file")
  .addOption(
    new Option("--format <format>", "output format").choices(["pretty", "json", "sarif"]).default("pretty"),
  )
  .addOption(
    new Option("--min-severity <severity>", "fail (exit 1) only at or above this severity")
      .choices(["critical", "high", "medium", "low"])
      .default("high"),
  )
  .action((path: string, options: { format: string; minSeverity: Severity }) => {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (error) {
      console.error(`warden: cannot read ${path}: ${error instanceof Error ? error.message : error}`);
      process.exitCode = 2;
      return;
    }

    let report: Report;
    try {
      report = scan(text);
    } catch (error) {
      console.error(`warden: failed to parse ${path}: ${error instanceof Error ? error.message : error}`);
      process.exitCode = 2;
      return;
    }

    const output =
      options.format === "json"
        ? renderJson(report)
        : options.format === "sarif"
          ? renderSarif(report, path)
          : renderPretty(report, path);
    process.stdout.write(output.endsWith("\n") ? output : output + "\n");

    process.exitCode = shouldFail(report, options.minSeverity) ? 1 : 0;
  });

program.parse();
