// Prints the browser side's check specs as JSON, read by calling the real functions in upstream's built browser
// bundle (dist/browser.global.js) rather than parsing its source. Run by scripts/generate_client_checks.py.
// Usage: node python/scripts/dump_client_checks.mjs dist/browser.global.js

import fs from "node:fs";
import vm from "node:vm";

// The IIFE build declares `var BotSignal` at the top level; loading it needs nothing browser-only.
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf-8"));
const bot = globalThis.BotSignal;

function spec(signal) {
  return { id: signal.id, description: signal.description, weight: signal.weight, confidence: signal.confidence };
}

// buildInstantSignals reads each check by id, in spec order, so a recording proxy lists the ids.
function readIds(call) {
  const ids = [];
  call(new Proxy({}, { get: (_target, key) => (typeof key === "string" && ids.push(key), undefined) }));
  return ids;
}

const instantIds = readIds((checks) => bot.buildInstantSignals(checks));
const instant = bot.buildInstantSignals({}).map(spec);
if (JSON.stringify(instant.map((s) => s.id)) !== JSON.stringify(instantIds)) {
  throw new Error("instant signals don't match the checks buildInstantSignals reads");
}

// Async signals are only included when triggered: trigger each one on its own (by true, or false for health checks).
const asyncIds = readIds((asyncChecks) => bot.buildInstantSignals({}, asyncChecks));
const instantAsync = asyncIds.map((id) => {
  for (const value of [true, false]) {
    const signal = bot.buildInstantSignals({}, { [id]: value }).find((s) => s.id === id);
    if (signal) return spec(signal);
  }
  throw new Error(`async check ${id} never triggers`);
});

const emptySamples = { mouseMoves: [], scrolls: [], keyPresses: [], clicks: [], touches: [], observationMs: 0 };
const behavioral = bot.buildBehavioralSignals(emptySamples).map(spec);
const sampleCountNames = Object.keys(bot.analyzeBehavioralSamples(emptySamples).sampleCounts);

console.log(JSON.stringify({ version: bot.VERSION, instant, instantAsync, behavioral, sampleCountNames }, null, 1));
