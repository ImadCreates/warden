#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { Command } from "commander";
import { scan } from "./index.js";

const program = new Command();

program
  .name("warden")
  .description("Scan Firebase Firestore security rules for insecure patterns.")
  .version("0.1.0");

program
  .command("scan")
  .description("Scan a firestore.rules file and report findings")
  .argument("<path>", "path to a firestore.rules file")
  .option("--format <format>", "output format: pretty | json | sarif", "json")
  .action((path: string) => {
    const text = readFileSync(path, "utf8");
    const report = scan(text);
    // Pretty and SARIF reporters land in M4; JSON is the placeholder default.
    console.log(JSON.stringify(report, null, 2));
    const shouldFail = report.findings.some(
      (finding) => finding.severity === "critical" || finding.severity === "high",
    );
    process.exitCode = shouldFail ? 1 : 0;
  });

program.parse();
