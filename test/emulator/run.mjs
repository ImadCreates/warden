// End-to-end validation of firewarden's `--write-tests` output against a real
// Firestore emulator. For each vulnerable fixture we:
//   1. generate the spec with the built firewarden CLI,
//   2. deploy the VULNERABLE rules and assert the generated suite fails (red) —
//      proving the vulnerability is real and the spec actually detects it,
//   3. deploy the HARDENED rules and assert the same suite passes (green).
//
// Run under the emulator:  npm test   (from this directory)
// which is:  firebase emulators:exec --project demo-firewarden "node run.mjs"
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { cpSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..");
const cli = join(repo, "dist", "cli.js");
const work = join(here, ".work");

// Each scenario names the vulnerable rules firewarden scans and the hardened
// rules that applying firewarden's suggestion produces. `vuln` resolves against
// the repo's canonical fixtures unless `vulnLocal` points at a rules file kept
// here (for shapes the shared fixtures don't cover, e.g. a read-only allow).
const SCENARIOS = [
  { flavor: "owner (OPEN_ACCESS)", vuln: "open-readwrite", hardened: "open-readwrite" },
  { flavor: "tenant (MISSING_TENANCY)", vuln: "missing-tenancy", hardened: "missing-tenancy" },
  { flavor: "unvalidated-write (UNVALIDATED_WRITE)", vuln: "unvalidated-write", hardened: "unvalidated-write" },
  { flavor: "lockdown (RECURSIVE_WILDCARD_OPEN)", vuln: "wildcard-open", hardened: "wildcard-open" },
  { flavor: "read-only (AUTH_ONLY_NOT_AUTHZ)", vulnLocal: "auth-only-readonly", hardened: "auth-only-readonly" },
  // Real Routy rulesets (github.com/.../Routy): the wide-open original and the
  // hardened production ruleset (whose remaining medium authz findings still
  // fail-red until the owner/tenant fix is applied).
  { flavor: "routy-old (real: wide open)", vulnLocal: "routy-old", hardened: "routy-old" },
  { flavor: "routy-current (real: production)", vulnLocal: "routy-current", hardened: "routy-current" },
];

function vulnPath(s) {
  return s.vulnLocal
    ? join(here, "vulnerable", `${s.vulnLocal}.rules`)
    : join(repo, "fixtures", `${s.vuln}.rules`);
}

function runVitest() {
  // cwd = work dir so the spec's readFileSync("firestore.rules") resolves and
  // module resolution walks up to test/emulator/node_modules. The local config
  // is essential: without it vitest's config discovery walks up and picks up
  // the repo's vitest.config.ts (include: test/**/*.test.ts), which excludes
  // these generated .js specs → "No test files found".
  const res = spawnSync("npx", ["vitest", "run", "--config", "vitest.config.js"], {
    cwd: work,
    env: process.env,
    encoding: "utf8",
    shell: true,
  });
  const out = `${res.stdout ?? ""}${res.stderr ?? ""}`;
  return { code: res.status, ran: /Test Files\s/.test(out), out };
}

function deploy(rulesPath) {
  cpSync(rulesPath, join(work, "firestore.rules"));
}

const results = [];
let ok = true;

for (const scenario of SCENARIOS) {
  const { flavor, hardened } = scenario;
  const vuln = vulnPath(scenario);
  rmSync(work, { recursive: true, force: true });
  mkdirSync(join(work, "specs"), { recursive: true });
  writeFileSync(
    join(work, "vitest.config.js"),
    'export default { test: { include: ["specs/**/*.test.js"] } };\n',
  );

  // firewarden exits 1 when it finds critical/high issues (its CI behavior),
  // so we can't treat a non-zero exit as failure here — the spec is written
  // regardless. Verify a spec file actually landed instead.
  const specsDir = join(work, "specs");
  spawnSync("node", [cli, "scan", vuln, "--write-tests", specsDir], { stdio: "ignore" });
  const generated = readdirSync(specsDir).filter((f) => f.endsWith(".test.js"));
  if (generated.length === 0) {
    console.error(`\n--- ${flavor}: FAILED --- firewarden generated no spec for ${vuln}`);
    ok = false;
    results.push({ flavor, redOk: false, greenOk: false, scenarioOk: false });
    continue;
  }

  // Vulnerable rules must make the generated suite FAIL (and actually run).
  deploy(vuln);
  const red = runVitest();
  const redOk = red.code !== 0 && red.ran;

  // Hardened rules must make the same suite PASS.
  deploy(join(here, "hardened", `${hardened}.rules`));
  const green = runVitest();
  const greenOk = green.code === 0 && green.ran;

  const scenarioOk = redOk && greenOk;
  ok = ok && scenarioOk;
  results.push({ flavor, redOk, greenOk, scenarioOk });
  if (!scenarioOk) {
    console.error(`\n--- ${flavor}: FAILED ---`);
    if (!redOk) console.error(`  vulnerable rules did not produce a red run (code=${red.code}, ran=${red.ran})\n${red.out}`);
    if (!greenOk) console.error(`  hardened rules did not produce a green run (code=${green.code}, ran=${green.ran})\n${green.out}`);
  }
}

rmSync(work, { recursive: true, force: true });

console.log("\nflavor                                     red(vuln)  green(hardened)");
console.log("-------------------------------------------------------------------");
for (const r of results) {
  console.log(
    `${r.flavor.padEnd(42)} ${(r.redOk ? "✓ fails" : "✗").padEnd(10)} ${r.greenOk ? "✓ passes" : "✗"}`,
  );
}
console.log(`\n${ok ? "PASS" : "FAIL"}: ${results.filter((r) => r.scenarioOk).length}/${results.length} flavors validated red→green`);
writeFileSync(join(here, "last-run.txt"), ok ? "PASS" : "FAIL");
process.exit(ok ? 0 : 1);
