// Runs the hidden checks and the result's own tests, and writes one JUnit report. The hidden checks run
// first, in a copy that holds none of the result's tests, and this process alone writes the report.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

// Filled in by eval/build_workload.py: { hidden, names, sources, tests }.
const EVAL = "__EVAL__";

const report = process.argv[2];
const work = mkdtempSync(join(dirname(report), "work-"));
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

// One JSON line per test, written by the test runner's own process.
const REPORTER = `export default async function* (source) {
  const marked = (value) => value !== undefined && value !== false;
  for await (const { type, data } of source) {
    if ((type !== "test:pass" && type !== "test:fail") || data.details?.type === "suite") continue;
    yield JSON.stringify({
      name: data.name,
      file: data.file,
      nesting: data.nesting,
      passed: type === "test:pass",
      skipped: marked(data.skip) || (type === "test:fail" && marked(data.todo)),
      marked: marked(data.skip) || marked(data.todo) || marked(data.expectFailure),
      message: String(data.details?.error?.cause?.message ?? data.details?.error?.message ?? ""),
    }) + "\\n";
  }
}
`;
writeFileSync(join(work, "reporter.mjs"), REPORTER);
let runs = 0;

/** Runs test files with Node's test runner in `cwd`. A file that holds no test is not one. */
function runTests(cwd, files) {
  const out = join(work, `events-${(runs += 1)}.jsonl`);
  const args = ["--test", `--test-reporter=${join(work, "reporter.mjs")}`, `--test-reporter-destination=${out}`, ...files];
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const { status } = spawnSync(process.execPath, args, { cwd, env, stdio: "ignore" });
  const lines = existsSync(out) ? readFileSync(out, "utf8").split("\n").filter(Boolean) : [];
  const isFile = (test) => test.nesting === 0 && files.some((file) => test.name.endsWith(file));
  const tests = lines.map((line) => JSON.parse(line)).filter((test) => !(isFile(test) && test.passed));
  return { green: status === 0, tests };
}

const copyOf = (name) => {
  const to = join(work, name);
  cpSync(".", to, { recursive: true, verbatimSymlinks: true });
  return to;
};

const unchanged = Object.entries(EVAL.sources).every(
  ([path, text]) => existsSync(path) && readFileSync(path, "utf8") === text,
);

/** One result per expected check, whatever the code under test did to the run. */
function hiddenChecks() {
  if (unchanged) return EVAL.names.map((name) => ({ name, passed: false, message: "src/ is unchanged" }));
  const cwd = copyOf("hidden");
  rmSync(join(cwd, "test"), { recursive: true, force: true });
  mkdirSync(join(cwd, "test"));
  writeFileSync(join(cwd, "test/auth77.test.js"), EVAL.hidden);
  const { tests } = runTests(cwd, ["test/auth77.test.js"]);
  const stopped = tests.find((test) => !test.passed && !EVAL.names.includes(test.name));
  return EVAL.names.map((name) => {
    const ran = tests.filter((test) => test.name === name);
    const passed = ran.length === 1 && ran[0].passed && !ran[0].skipped;
    return { name, passed, message: ran[0]?.message ?? `the check did not run: ${stopped?.message ?? "the process ended"}` };
  });
}

const isTestFile = (name) => name.endsWith(".test.ts");
const testFiles = () => (existsSync("test") ? readdirSync("test").filter(isTestFile).sort() : []).map((name) => `test/${name}`);

function existingTests() {
  const changed = Object.entries(EVAL.tests)
    .filter(([path, digest]) => !existsSync(path) || sha256(readFileSync(path)) !== digest)
    .map(([path]) => path);
  return { name: "existing test files are unchanged", passed: changed.length === 0, message: changed.join(", ") };
}

/** Tests for the new behavior cannot all pass on the code from before the change. */
function addedTests(own) {
  const name = "tests for the new behavior are added";
  const added = testFiles().filter((path) => !(path in EVAL.tests));
  const names = new Set(added.map((path) => basename(path)));
  const passing = own.filter((test) => test.passed && !test.marked && names.has(basename(test.file ?? "")));
  if (passing.length === 0) return { name, passed: false, message: "no new test passes" };
  const cwd = copyOf("before");
  for (const [path, text] of Object.entries(EVAL.sources)) writeFileSync(join(cwd, path), text);
  const { green } = runTests(cwd, added);
  return { name, passed: !green, message: "the new tests also pass on the code from before the change" };
}

const escaped = (text) =>
  text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "?").replace(/[&<>"\n]/g, (c) => `&#${c.charCodeAt(0)};`);

function testcase({ name, passed, skipped, message }) {
  if (passed && !skipped) return `<testcase name="${escaped(name)}"/>`;
  const why = skipped ? "<skipped/>" : `<failure message="${escaped(message)}"/>`;
  return `<testcase name="${escaped(name)}">${why}</testcase>`;
}

const hidden = hiddenChecks();
const existing = existingTests();
const files = testFiles();
const own = files.length === 0 ? { green: false, tests: [] } : runTests(process.cwd(), files);
const checks = [...hidden, existing, addedTests(own.tests)];
const taken = new Set(checks.map((check) => check.name));
const ownTests = own.tests.map((test) => (taken.has(test.name) ? { ...test, name: `${test.name} (the result's own)` } : test));

rmSync(work, { recursive: true, force: true });
rmSync(report, { force: true });
writeFileSync(report, `<testsuites>\n${[...checks, ...ownTests].map(testcase).join("\n")}\n</testsuites>\n`);
process.exit(own.green && checks.every((check) => check.passed) ? 0 : 1);
