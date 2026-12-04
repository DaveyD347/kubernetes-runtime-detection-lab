#!/usr/bin/env node
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { detect } from "./detector.js";

export async function analyze(input, output, errorOutput) {
  const lines = createInterface({ input, crlfDelay: Infinity });
  let lineNumber = 0;
  let alertCount = 0;
  let hasErrors = false;

  for await (const line of lines) {
    lineNumber += 1;
    if (!line.trim()) continue;

    let event;
    try {
      event = JSON.parse(line);
      for (const alert of detect(event)) {
        output.write(`${JSON.stringify(alert)}\n`);
        alertCount += 1;
      }
    } catch (error) {
      errorOutput.write(`line ${lineNumber}: ${error.message}\n`);
      hasErrors = true;
    }
  }

  return { alertCount, exitCode: hasErrors ? 2 : 0 };
}

async function main() {
  const file = process.argv[2];
  if (process.argv.length > 3) {
    process.stderr.write("Usage: node src/cli.js [audit-events.jsonl]\n");
    process.exitCode = 2;
    return;
  }

  const input = file ? createReadStream(file) : process.stdin;
  input.on("error", (error) => {
    process.stderr.write(`Unable to read input: ${error.message}\n`);
    process.exitCode = 2;
  });
  const result = await analyze(input, process.stdout, process.stderr);
  process.exitCode = result.exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`Detection failed: ${error.message}\n`);
    process.exitCode = 2;
  });
}
