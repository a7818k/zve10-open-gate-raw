import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./viewunified2-v2b.js", import.meta.url), "utf8");
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const runWorkflow = new AsyncFunction("args", "pipeline", "agent",
  source.replace("export const meta", "const meta"));
const pipeline = (items, triage, trace) =>
  Promise.all(items.map(async (item) => trace(await triage(item), item)));

const layout = "movie-rec-layout";
const hlg = "act-hlg";
const witness = {
  claim: "The logger receives the ACT_HLG format string.",
  entry: "0x0050cc8c",
  site: "0x0050cc98",
  target: "0x007d135d",
  verificationCommand: "python -m tools.research.bl_disasm dis 0x50cc8c",
};
const report = (slice, observations = [witness], verdict = "supported") =>
  ({ slice, verdict, observations, limitations: [] });

function run(traces, triages = {}) {
  return runWorkflow({
    sourceCommit: "a".repeat(40), image: "/tmp/viewUnified2.so",
    layoutStrings: [], layoutAbi: {}, tags: { MovieRecView: {}, ACT_HLG: {
      verifiedReferences: [{ function: witness.entry, site: witness.site, target: witness.target }],
    } },
  }, pipeline, async (_prompt, { phase, label }) => {
    if (phase === "Triage") return triages[label] ?? { slice: label, candidates: ["Entry"], limitations: [] };
    return traces[label] ?? null;
  });
}

test("rejects a trace from another slice and placeholder observations", async () => {
  const results = await run({
    [layout]: report(hlg),
    [hlg]: report(hlg, [{ claim: "x", entry: "y", site: "z", target: "w", verificationCommand: "c" }]),
  });
  assert.deepEqual(results.map(({ status, trace }) => [status, trace]), [
    ["invalid-result", null], ["invalid-result", null],
  ]);
});

test("rejects an HLG supported result without a matching firmware witness", async () => {
  const results = await run({ [hlg]: report(hlg, [{ ...witness, site: "0x00123456" }]) });
  assert.equal(results[1].status, "invalid-result");
});

test("rejects mislabeled triage and preserves unresolved and supported reports", async () => {
  const traces = { [layout]: report(layout, [], "unresolved"), [hlg]: report(hlg) };
  assert.deepEqual((await run(traces)).map(({ status }) => status), ["reported", "reported"]);
  const results = await run(traces, { [layout]: { slice: hlg, candidates: [], limitations: [] } });
  assert.equal(results[0].status, "invalid-result");
  assert.equal(results[1].status, "reported");
});
