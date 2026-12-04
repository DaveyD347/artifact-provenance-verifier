#!/usr/bin/env node

import { lstat, readFile } from "node:fs/promises";
import path from "node:path";
import { verifyArtifact } from "../src/verify.js";

function usage() {
  return "Usage: node bin/verify.js --layout DIR --evidence FILE --policy FILE";
}

function parseArgs(args) {
  const parsed = {};
  for (let i = 0; i < args.length; i += 1) {
    const option = args[i];
    if (!["--layout", "--evidence", "--policy"].includes(option)) {
      throw new Error(`Unknown option: ${option}`);
    }
    if (parsed[option] !== undefined || args[i + 1] === undefined || args[i + 1].startsWith("--")) {
      throw new Error(`Expected exactly one value for ${option}`);
    }
    parsed[option] = args[++i];
  }
  for (const option of ["--layout", "--evidence", "--policy"]) {
    if (parsed[option] === undefined) throw new Error(`Missing required option: ${option}`);
  }
  return parsed;
}

async function readJson(file, label) {
  let text;
  try {
    const info = await lstat(file);
    if (!info.isFile() || info.isSymbolicLink()) throw new Error("expected a regular file");
    if (info.size > 4 * 1024 * 1024) throw new Error("file exceeds the 4194304-byte limit");
    text = await readFile(file, "utf8");
  } catch (error) {
    throw new Error(`Cannot read ${label} '${file}': ${error.message}`);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`Invalid JSON in ${label} '${file}': ${error.message}`);
  }
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`${error.message}\n${usage()}`);
    process.exitCode = 2;
    return;
  }

  const base = process.cwd();
  const layout = path.resolve(base, args["--layout"]);
  const evidenceFile = path.resolve(base, args["--evidence"]);
  const policyFile = path.resolve(base, args["--policy"]);

  try {
    const [evidence, policy] = await Promise.all([
      readJson(evidenceFile, "evidence"),
      readJson(policyFile, "policy"),
    ]);
    const result = await verifyArtifact({ layout, evidence, policy });
    for (const check of result.checks) {
      console.log(`${check.ok ? "PASS" : "FAIL"} ${check.name}: ${check.message}`);
    }
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    console.error(`ERROR ${error.message}`);
    process.exitCode = 2;
  }
}

void main();
