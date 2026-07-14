#!/usr/bin/env node

"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { demoResult, overallVerdict } = require("./check.js");

test("patched demo uses a CVE-scoped verdict", () => {
  const result = demoResult("patched");
  assert.equal(result.overall.verdict, "PATCHED FOR CVE-2025-3248");
  assert.match(result.overall.summary, /not a general server-safety verdict/i);
  assert.doesNotMatch(JSON.stringify(result.overall), /\byou(?:'re| are) fine\b/i);
  assert.doesNotMatch(JSON.stringify(result.overall), /\bsafe\b/i);
});

test("open endpoint remains exposed", () => {
  const result = demoResult("exposed");
  assert.equal(result.overall.verdict, "EXPOSED");
  assert.equal(result.overall.exitCode, 1);
});

test("authentication without a patched version is inconclusive", () => {
  const result = overallVerdict([
    { key: "reachable", state: "pass" },
    { key: "auth", exposure: "protected" },
    { key: "version", versionStatus: "vulnerable" },
  ]);
  assert.equal(result.verdict, "NEEDS ATTENTION");
  assert.equal(result.exitCode, 2);
});
