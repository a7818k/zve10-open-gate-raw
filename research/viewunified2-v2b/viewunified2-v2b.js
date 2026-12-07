export const meta = {
  name: "viewunified2-v2b",
  description: "Research the ILCE-6400 Movie REC layout and ACT_HLG references",
  phases: [{ title: "Triage" }, { title: "Trace" }],
  inputSchema: {
    type: "object",
    required: ["sourceCommit", "image", "imageSha256", "layoutAbi", "layoutStrings", "tags"],
    properties: {
      sourceCommit: { type: "string", minLength: 40, maxLength: 64 },
      image: { type: "string", minLength: 1 },
      imageSha256: { const: "1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2" },
      layoutAbi: { type: "object" },
      layoutStrings: { type: "array" },
      tags: {
        type: "object",
        required: ["MovieRecView", "ACT_HLG"],
        properties: {
          MovieRecView: { type: "object" },
          ACT_HLG: {
            type: "object",
            required: ["verifiedReferences"],
            properties: { verifiedReferences: { type: "array", items: { type: "object" } } },
          },
        },
      },
    },
  },
};

const slices = [
  {
    id: "movie-rec-layout",
    question: "Find the Movie REC layout binding and determine whether a verified path uses the V2A panel-aspect selector at 0x2BF8EC or aspect flag at 0x2FB768.",
    candidates: {
      abi: args.layoutAbi,
      layoutStrings: args.layoutStrings,
      tag: args.tags.MovieRecView,
    },
  },
  {
    id: "act-hlg",
    question: "Verify code consumers of the ACT_HLG tag from known function entries. Distinguish tag consumption from any claim about HLG settings or runtime behavior.",
    candidates: args.tags.ACT_HLG,
  },
];

const source = JSON.stringify({
  commit: args.sourceCommit,
  image: args.image,
  sha256: args.imageSha256,
});
const workerRules = [
  "Work read-only on stock camera display behavior. Use the local library on this host.",
  "Keep the binary local. Report concise evidence, virtual addresses and commands.",
  "Leave tracked files, Git refs and GitHub untouched. Report any missing input as a blocker.",
  "Submit only the final result. Do not test the result tool with placeholder data.",
].join("\n");

const address = { type: "string", minLength: 10, maxLength: 10 };
const virtualAddress = /^0x[0-9a-f]{8}$/i;
const validWitness = ({ entry, site, target }) =>
  [entry, site, target].every((value) => virtualAddress.test(value));

const results = await pipeline(
  slices,
  (slice) => agent([
    workerRules,
    "Triage this question using the deterministic receipt. Pick at most four candidate entry points.",
    "For each, explain what the receipt establishes and what the tracer needs to check.",
    "Result slice: " + slice.id,
    slice.question,
    "Source: " + source,
    "Receipt: " + JSON.stringify(slice.candidates),
  ].join("\n"), {
    provider: "acp-omp",
    model: "odu-llm/qwen3-8-flash-next",
    reasoningLevel: "low",
    phase: "Triage",
    label: slice.id,
    schema: {
      type: "object",
      required: ["slice", "candidates", "limitations"],
      properties: {
        slice: { const: slice.id },
        candidates: { type: "array", maxItems: 4, items: { type: "string" } },
        limitations: { type: "array", items: { type: "string" } },
      },
    },
  }),
  async (triage, slice) => {
    if (!triage) return null;
    if (triage.slice !== slice.id) return { invalid: "Triage returned another slice" };

    const trace = await agent([
      workerRules,
      "Verify the image SHA-256 and source commit before tracing. Use existing ELF and disassembly tools.",
      "Trace from a known function entry. For a direct call, record the call site, target and any veneer.",
      "For a tag or layout binding, record the instructions or relocation that establish the reference.",
      "Return an unresolved verdict if the evidence does not establish the answer. A bounded search cannot prove that a reference never occurs.",
      "Result slice: " + slice.id,
      "Use only zero-padded ELF virtual addresses in entry, site and target. Put names and explanation in claim.",
      "For a supported ACT_HLG result, include at least one exact function, site and target triple from verifiedReferences.",
      slice.question,
      "Source: " + source,
      "Receipt: " + JSON.stringify(slice.candidates),
      "Triage: " + JSON.stringify(triage),
    ].join("\n"), {
      provider: "acp-omp",
      model: "odu-llm/glm-5.3-w4a8",
      reasoningLevel: "high",
      phase: "Trace",
      label: slice.id,
      schema: {
        type: "object",
        required: ["slice", "verdict", "observations", "limitations"],
        properties: {
          slice: { const: slice.id },
          verdict: { enum: ["supported", "unresolved", "blocked"] },
          observations: {
            type: "array",
            maxItems: 8,
            items: {
              type: "object",
              required: ["claim", "entry", "site", "target", "verificationCommand"],
              properties: {
                claim: { type: "string", minLength: 1 },
                entry: address,
                site: address,
                target: address,
                verificationCommand: { type: "string", minLength: 1 },
              },
            },
          },
          limitations: { type: "array", items: { type: "string" } },
        },
      },
    });
    if (!trace) return null;
    if (trace.slice !== slice.id || !trace.observations.every(validWitness)) {
      return { invalid: "Trace has a mismatched slice or malformed address" };
    }
    if (slice.id === "act-hlg" && trace.verdict === "supported" && trace.observations.length) {
      const hasTagWitness = trace.observations.some(({ entry, site, target }) =>
        slice.candidates.verifiedReferences.some((ref) =>
          parseInt(entry, 16) === parseInt(ref.function, 16) &&
          parseInt(site, 16) === parseInt(ref.site, 16) &&
          parseInt(target, 16) === parseInt(ref.target, 16)));
      if (!hasTagWitness) return { invalid: "ACT_HLG trace lacks a receipt witness" };
    }
    return trace;
  },
);

return slices.map((slice, i) => {
  const trace = results[i];
  if (!trace) return { slice: slice.id, status: "worker-failed", trace: null };
  if (trace.invalid) return { slice: slice.id, status: "invalid-result", reason: trace.invalid, trace: null };
  if (trace.verdict === "supported" && !trace.observations.length) {
    return { slice: slice.id, status: "missing-evidence", trace };
  }
  return { slice: slice.id, status: "reported", trace };
});
