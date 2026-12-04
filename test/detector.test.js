import test from "node:test";
import assert from "node:assert/strict";
import { createReadStream } from "node:fs";
import { PassThrough } from "node:stream";
import { analyze } from "../src/cli.js";
import { detect } from "../src/detector.js";

function collect(stream) {
  let value = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => { value += chunk; });
  return () => value;
}

test("benign baseline produces no alerts", async () => {
  const output = new PassThrough();
  const errors = new PassThrough();
  const getOutput = collect(output);
  const getErrors = collect(errors);
  const result = await analyze(createReadStream("fixtures/baseline.jsonl"), output, errors);

  assert.equal(result.alertCount, 0);
  assert.equal(result.exitCode, 0);
  assert.equal(getOutput(), "");
  assert.equal(getErrors(), "");
});

test("synthetic suspicious events produce evidence-rich, mapped alerts", async () => {
  const output = new PassThrough();
  const errors = new PassThrough();
  const getOutput = collect(output);
  const getErrors = collect(errors);
  const result = await analyze(createReadStream("fixtures/suspicious.jsonl"), output, errors);
  const alerts = getOutput().trim().split("\n").map((line) => JSON.parse(line));

  assert.equal(result.alertCount, 4);
  assert.equal(result.exitCode, 0);
  assert.equal(getErrors(), "");
  assert.deepEqual(alerts.map((alert) => alert.ruleId), ["KRD001", "KRD002", "KRD003", "KRD004"]);
  assert.equal(alerts[0].evidence.auditID, "synthetic-exec-001");
  assert.equal(alerts[0].evidence.user, "alice@example.test");
  assert.equal(alerts[0].evidence.namespace, "payments");
  assert.equal(alerts[0].attack.techniqueId, "T1609");
  assert.match(alerts[0].attack.url, /^https:\/\/attack\.mitre\.org\//);
});

test("does not alert for unprivileged workload creation", () => {
  assert.deepEqual(detect({
    verb: "create",
    objectRef: { resource: "pods" },
    requestObject: {
      kind: "Pod",
      spec: { containers: [{ name: "app", image: "example.invalid/app:1" }] }
    }
  }), []);
});

test("reports malformed JSON with the line number and a nonzero result", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const errors = new PassThrough();
  const getOutput = collect(output);
  const getErrors = collect(errors);
  const resultPromise = analyze(input, output, errors);
  input.end('{"verb":"get","objectRef":{"resource":"pods"}}\nnot-json\n');
  const result = await resultPromise;

  assert.equal(result.alertCount, 0);
  assert.equal(result.exitCode, 2);
  assert.equal(getOutput(), "");
  assert.match(getErrors(), /^line 2: /);
});
