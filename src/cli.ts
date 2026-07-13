#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Command, Option } from "commander";
import { generateTest, scan } from "./index.js";
import { renderJson } from "./report/json.js";
import { renderPretty } from "./report/pretty.js";
import { renderSarif } from "./report/sarif.js";
import { shouldFail } from "./report/severity.js";
import type { Report, Severity } from "./detectors/types.js";

// Read the version from package.json so `--version` can never go stale.
// dist/cli.js sits one level below package.json in both the repo and the
// published tarball.
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
  version: string;
};

const program = new Command();

program
  .name("firewarden")
  .description("Scan Firebase Firestore security rules for insecure patterns.")
  .version(pkg.version);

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
  .option(
    "--write-tests [dir]",
    "write a @firebase/rules-unit-testing spec per finding (default dir: firewarden-tests)",
  )
  .action((path: string, options: { format: string; minSeverity: Severity; writeTests?: string | boolean }) => {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (error) {
      console.error(`firewarden: cannot read ${path}: ${error instanceof Error ? error.message : error}`);
      process.exitCode = 2;
      return;
    }

    let report: Report;
    try {
      report = scan(text, { suggestions: true });
    } catch (error) {
      console.error(`firewarden: failed to parse ${path}: ${error instanceof Error ? error.message : error}`);
      process.exitCode = 2;
      return;
    }

    if (options.writeTests) {
      const dir = typeof options.writeTests === "string" ? options.writeTests : "firewarden-tests";
      mkdirSync(dir, { recursive: true });
      for (const finding of report.findings) {
        const name = `${finding.id.toLowerCase().replace(/_/g, "-")}-line${finding.line}.test.js`;
        writeFileSync(join(dir, name), generateTest(finding));
      }
      console.error(`firewarden: wrote ${report.findings.length} test spec(s) to ${dir}/`);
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
