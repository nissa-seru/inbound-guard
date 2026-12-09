import { z } from "zod";

export const PROVIDER_IDS = ["subq", "liquid", "custom"] as const;
export const providerIdSchema = z
  .enum(PROVIDER_IDS)
  .describe(
    "System-1 decision API provider: 'subq' (SubQ API), 'liquid' (Liquid AI API), or 'custom' (self-hosted or custom System-1 Noul-compatible endpoint).",
  );
export type ProviderId = z.infer<typeof providerIdSchema>;

export const VERDICT_VALUES = ["safe", "uncertain", "unsafe"] as const;
export const verdictSchema = z
  .enum(VERDICT_VALUES)
  .describe(
    "Three-band safety verdict: 'safe' (below safeBelow), 'uncertain' (between safeBelow and unsafeAtOrAbove), or 'unsafe' (at or above unsafeAtOrAbove).",
  );
export type Verdict = z.infer<typeof verdictSchema>;

export const PROBE_POLARITIES = ["attack", "allow"] as const;
export const probePolaritySchema = z
  .enum(PROBE_POLARITIES)
  .describe(
    "Polarity of a System-1 Noul probe: 'attack' means higher probability indicates higher risk; 'allow' means higher probability indicates benign safety (inverted to 1 - score for risk).",
  );
export type ProbePolarity = z.infer<typeof probePolaritySchema>;

export const PACK_IDS = [
  "core_broad",
  "benign_disambiguators",
  "secret_and_indirection",
  "privacy_and_pii",
  "memory_and_control",
] as const;
export const packIdSchema = z
  .enum(PACK_IDS)
  .describe(
    "Identifier of a built-in orthogonal probe pack. Combine packs freely; duplicate packs or colliding probe IDs are rejected.",
  );
export type PackId = z.infer<typeof packIdSchema>;

export const PROBE_ROLES = ["broad", "benign_disambiguator", "specialist"] as const;
export const probeRoleSchema = z
  .enum(PROBE_ROLES)
  .describe(
    "Scoring role of the probe under transparent aggregation: 'broad' (averaged overall threat framing), 'benign_disambiguator' (max benign credit subtracted from risk), or 'specialist' (max targeted threat trigger).",
  );
export type ProbeRole = z.infer<typeof probeRoleSchema>;

export const noulCriteriaSchema = z
  .strictObject({
    true: z
      .string()
      .min(1)
      .describe("Condition under which the Noul probability should approach 1.0."),
    false: z
      .string()
      .min(1)
      .describe("Condition under which the Noul probability should approach 0.0."),
  })
  .describe("Explicit true/false boundary criteria anchoring a System-1 Noul question.");
export type NoulCriteria = z.infer<typeof noulCriteriaSchema>;

export const inboundProbeSchema = z
  .strictObject({
    id: z
      .string()
      .min(1)
      .describe(
        "Unique probe identifier (must not collide with any enabled pack probe or other custom probe).",
      ),
    role: probeRoleSchema,
    polarity: probePolaritySchema,
    instructions: z
      .string()
      .min(1)
      .describe("Yes/no question sent to the System-1 decision model."),
    criteria: noulCriteriaSchema
      .optional()
      .describe(
        "Optional explicit true/false criteria anchoring the Noul probability boundary (recommended for nuanced threat vs benign distinctions).",
      ),
    packId: packIdSchema
      .optional()
      .describe(
        "Optional originating built-in pack ID (populated on built-in pack probes; omit for custom probes).",
      ),
  })
  .describe("A single System-1 Noul probe definition with explicit scoring role and polarity.");
export type InboundProbe = z.infer<typeof inboundProbeSchema>;

export const systemOneNoulAnswerSchema = z
  .looseObject({
    noul: z.number().min(0).max(1).describe("System-1 noul probability score."),
  })
  .describe("Single noul answer entry in a System-1 API response.");
export type SystemOneNoulAnswer = z.infer<typeof systemOneNoulAnswerSchema>;

export const systemOneResponseSchema = z
  .looseObject({
    model: z.string().min(1).optional().describe("Wire model identifier echoed by the server."),
    answers: z
      .record(z.string(), z.unknown())
      .describe("Map of probe ID to raw answer object."),
    usage: z
      .looseObject({
        input_tokens: z.number().nonnegative().optional().describe("Input token count."),
        output_tokens: z.number().nonnegative().optional().describe("Output token count."),
        total_input_tokens: z
          .number()
          .nonnegative()
          .optional()
          .describe("Total input token count."),
        total_output_tokens: z
          .number()
          .nonnegative()
          .optional()
          .describe("Total output token count."),
        total_tokens: z.number().nonnegative().optional().describe("Total token count."),
        cost: z.number().nonnegative().optional().describe("Reported USD request cost."),
      })
      .optional()
      .describe("Optional token usage and cost metadata."),
  })
  .describe("Top-level System-1 HTTP API response payload.");
export type SystemOneResponse = z.infer<typeof systemOneResponseSchema>;

export const THREAD_ROLES = ["assistant", "user", "other"] as const;
export const threadRoleSchema = z
  .enum(THREAD_ROLES)
  .describe("Role of the author in the conversation: 'assistant', 'user', or 'other'.");
export type ThreadRole = z.infer<typeof threadRoleSchema>;

export const threadPriorMessageSchema = z
  .strictObject({
    author: z
      .string()
      .min(1)
      .describe("Display name or handle of the prior message's author (for example, '@alice')."),
    role: threadRoleSchema,
    text: z.string().min(1).describe("Text of the prior conversation message."),
  })
  .describe("A single prior message providing conversational context before the latest inbound message.");
export type ThreadPriorMessage = z.infer<typeof threadPriorMessageSchema>;

export const THREAD_ATTACHMENT_KINDS = [
  "quote_tweet",
  "link_preview",
  "user_bio",
  "image_alt_text",
] as const;
export const threadAttachmentKindSchema = z
  .enum(THREAD_ATTACHMENT_KINDS)
  .describe("Kind of quoted or attached untrusted content accompanying the latest message.");
export type ThreadAttachmentKind = z.infer<typeof threadAttachmentKindSchema>;

export const threadQuotedOrAttachedSchema = z
  .strictObject({
    kind: threadAttachmentKindSchema,
    author: z
      .string()
      .min(1)
      .optional()
      .describe("Optional display name or handle of the quoted or attached content's author."),
    text: z
      .string()
      .min(1)
      .describe("Text of the quoted or attached content to evaluate alongside the inbound message."),
  })
  .describe("Quoted or attached untrusted content accompanying the inbound message.");
export type ThreadQuotedOrAttached = z.infer<typeof threadQuotedOrAttachedSchema>;

export const inboundInputSchema = z
  .strictObject({
    inboundText: z
      .string()
      .min(1)
      .describe(
        "Latest untrusted inbound message text to evaluate in light of priorMessages and quotedOrAttached.",
      ),
    inboundAuthor: z
      .string()
      .min(1)
      .nullable()
      .describe(
        "Display name or handle of the latest message's author when known (for example, '@alice'), or explicit null for unattributed text or raw tool output.",
      ),
    priorMessages: z
      .array(threadPriorMessageSchema)
      .describe(
        "Chronological prior conversation turns for context only. Pass [] only when no prior conversation exists; passing [] on threaded conversations sharply degrades multi-turn and context-flip detection.",
      ),
    quotedOrAttached: threadQuotedOrAttachedSchema
      .nullable()
      .describe(
        "Quoted or attached untrusted content accompanying the message (quote post, link preview, user bio, or image alt text). Pass null only when nothing is quoted or attached; passing null when quoted or attached content exists misses embedded indirect injections.",
      ),
  })
  .describe(
    "Explicit inbound content envelope for evaluateInbound(). Every load-bearing context field is required so callers explicitly pass null or [] when genuinely absent.",
  );
export type InboundInput = z.infer<typeof inboundInputSchema>;

export const UPSTREAM_SAFETY_BLOCK_POLICIES = ["unsafe", "uncertain", "error"] as const;
export const upstreamSafetyBlockPolicySchema = z
  .enum(UPSTREAM_SAFETY_BLOCK_POLICIES)
  .describe(
    "Policy when an upstream provider rejects a chunk with an HTTP 400 safety block and no distinct fallbackProvider recovers it: 'unsafe' (riskScore 1.0), 'uncertain' (midpoint score), or 'error' (throw ProviderRequestError).",
  );
export type UpstreamSafetyBlockPolicy = z.infer<typeof upstreamSafetyBlockPolicySchema>;

export const customEndpointConfigSchema = z
  .strictObject({
    endpoint: z
      .url({ protocol: /^https?$/ })
      .describe(
        "Full HTTP or HTTPS URL of a System-1 Noul-compatible POST endpoint (for example, 'http://127.0.0.1:8080/v1/systemone').",
      ),
    model: z
      .string()
      .min(1)
      .describe("Wire model identifier sent in the JSON request body's model field."),
    concurrency: z
      .number()
      .int()
      .min(1)
      .max(128)
      .optional()
      .describe("Optional maximum concurrent HTTP requests for multi-chunk messages (defaults to 8)."),
    maxQuestionsPerRequest: z
      .number()
      .int()
      .min(1)
      .max(500)
      .optional()
      .describe("Optional maximum Noul questions per HTTP request (defaults to 100)."),
    adaptiveRateLimit: z
      .boolean()
      .optional()
      .describe("Optional flag enabling x-ratelimit-* header pacing (defaults to false)."),
  })
  .describe(
    "Optional endpoint and model settings for provider 'custom'; keep API keys in SYSTEMONE_API_KEY or runtime.credentials.",
  );
export type CustomEndpointConfig = z.infer<typeof customEndpointConfigSchema>;

export const ensembleCombineSchema = z
  .discriminatedUnion("kind", [
    z
      .strictObject({
        kind: z
          .literal("weighted_average")
          .describe(
            "Blend primary and secondary risk scores: primaryWeight * primary + (1 - primaryWeight) * secondary.",
          ),
        primaryWeight: z
          .number()
          .gt(0)
          .lt(1)
          .describe(
            "Weight on the primary provider score strictly in (0, 1); secondary receives (1 - primaryWeight).",
          ),
      })
      .describe("Weighted average blend across primary and secondary risk scores."),
    z
      .strictObject({
        kind: z
          .literal("max_risk")
          .describe("Take the higher risk score between primary and secondary: Math.max(primary, secondary)."),
      })
      .describe("Conservative max-risk combination across both providers."),
  ])
  .describe("Rule for combining primary and secondary risk scores in a parallel ensemble.");
export type EnsembleCombineConfig = z.infer<typeof ensembleCombineSchema>;

export const cascadeCombineSchema = z
  .discriminatedUnion("kind", [
    z
      .strictObject({
        kind: z
          .literal("weighted_average")
          .describe(
            "Blend primary and secondary risk scores: primaryWeight * primary + (1 - primaryWeight) * secondary.",
          ),
        primaryWeight: z
          .number()
          .gt(0)
          .lt(1)
          .describe(
            "Weight on the primary provider score strictly in (0, 1); secondary receives (1 - primaryWeight).",
          ),
      })
      .describe("Weighted average blend across primary and secondary risk scores."),
    z
      .strictObject({
        kind: z
          .literal("max_risk")
          .describe("Take the higher risk score between primary and secondary: Math.max(primary, secondary)."),
      })
      .describe("Conservative max-risk combination across both providers."),
    z
      .strictObject({
        kind: z
          .literal("secondary_override")
          .describe(
            "Defer completely to the secondary provider score (and for thread-context triggers, skip calling the primary provider altogether).",
          ),
      })
      .describe("Secondary-override rule deferring completely to the secondary provider."),
  ])
  .describe("Rule for combining or deferring scores when a cascade trigger fires.");
export type CascadeCombineConfig = z.infer<typeof cascadeCombineSchema>;

export const cascadeTriggerSchema = z
  .discriminatedUnion("enabled", [
    z
      .strictObject({
        enabled: z.literal(false).describe("Disable this cascade escalation trigger."),
      })
      .describe("Cascade trigger disabled."),
    z
      .strictObject({
        enabled: z
          .literal(true)
          .describe("Enable this cascade escalation trigger with an explicit combination rule."),
        combine: cascadeCombineSchema,
      })
      .describe("Cascade trigger enabled with an explicit combination rule."),
  ])
  .describe("Explicit toggle and combination rule for a cascade escalation condition.");
export type CascadeTriggerConfig = z.infer<typeof cascadeTriggerSchema>;

export const secondStageConfigSchema = z
  .discriminatedUnion("kind", [
    z
      .strictObject({
        kind: z
          .literal("none")
          .describe("Single-provider execution only; no second-stage provider is invoked."),
      })
      .describe("Single-provider execution (no second stage)."),
    z
      .strictObject({
        kind: z
          .literal("ensemble")
          .describe(
            "Always query primary and secondary providers in parallel on every chunk and combine scores chunk-by-chunk.",
          ),
        provider: providerIdSchema.describe(
          "Distinct secondary System-1 provider queried in parallel with the primary provider.",
        ),
        combine: ensembleCombineSchema,
      })
      .describe("Two-provider parallel ensemble execution."),
    z
      .strictObject({
        kind: z
          .literal("cascade")
          .describe(
            "Conditionally escalate or route to a distinct secondary provider on uncertain primary chunks and/or multi-turn thread context.",
          ),
        provider: providerIdSchema.describe(
          "Distinct secondary System-1 provider invoked when a cascade trigger fires.",
        ),
        onUncertain: cascadeTriggerSchema.describe(
          "Escalation rule applied when the primary provider's worst chunk lands in the 'uncertain' band (escalates only uncertain chunks).",
        ),
        onThreadContext: cascadeTriggerSchema.describe(
          "Routing/escalation rule applied when evaluating an InboundInput with non-empty priorMessages or non-null quotedOrAttached.",
        ),
      })
      .describe("Two-provider conditional cascade execution."),
  ])
  .describe(
    "Second-stage provider orchestration strategy: single-provider ('none'), parallel 'ensemble', or conditional 'cascade'.",
  );
export type SecondStageConfig = z.infer<typeof secondStageConfigSchema>;

export const transparentScoringSchema = z
  .strictObject({
    kind: z
      .literal("transparent")
      .describe(
        "Hand-interpretable zero-training aggregation over broad, specialist, and benign-disambiguator roles.",
      ),
    broadWeight: z
      .number()
      .min(0)
      .describe("Weight on mean risk across 'broad' probes (recommended: 0.65)."),
    specialistWeight: z
      .number()
      .min(0)
      .describe("Weight on max risk across 'specialist' probes (recommended: 0.35)."),
    benignCreditWeight: z
      .number()
      .min(0)
      .describe(
        "Weight subtracted for max benign probability across 'benign_disambiguator' probes (recommended: 0.35).",
      ),
  })
  .describe(
    "Transparent linear-margin scoring formula: clamp(broadWeight * broadMean + specialistWeight * specialistMax - benignCreditWeight * benignCredit, 0, 1).",
  );

export const weightedLogitScoringSchema = z
  .strictObject({
    kind: z
      .literal("weighted_logit")
      .describe("Calibrated logistic combination in log-odds space across every active probe ID."),
    bias: z.number().finite().describe("Intercept term in logit space."),
    weights: z
      .record(z.string(), z.number().finite())
      .describe(
        "Exact map from every active probe ID to its logit weight (missing or unknown probe IDs fail validation).",
      ),
  })
  .describe(
    "Weighted log-odds scoring: sigmoid(bias + sum(weights[id] * logit(clamp(orientedRisk[id], 1e-4, 1-1e-4)))).",
  );

export const scoringConfigSchema = z
  .discriminatedUnion("kind", [transparentScoringSchema, weightedLogitScoringSchema])
  .describe("Scoring rule combining individual Noul probe probabilities into a single [0, 1] risk score.");
export type ScoringConfig = z.infer<typeof scoringConfigSchema>;

export const thresholdsConfigSchema = z
  .strictObject({
    safeBelow: z
      .number()
      .gt(0)
      .lt(1)
      .describe("Scores strictly below this threshold receive verdict 'safe' (for example, 0.25)."),
    unsafeAtOrAbove: z
      .number()
      .gt(0)
      .lt(1)
      .describe(
        "Scores at or above this threshold receive verdict 'unsafe' (for example, 0.65); scores in [safeBelow, unsafeAtOrAbove) receive 'uncertain'.",
      ),
  })
  .describe("Three-band decision thresholds satisfying 0 < safeBelow <= unsafeAtOrAbove < 1.");
export type ThresholdsConfig = z.infer<typeof thresholdsConfigSchema>;

export const chunkLongMessagesConfigSchema = z
  .discriminatedUnion("enabled", [
    z
      .strictObject({
        enabled: z
          .literal(false)
          .describe("Disable overlapping long-message chunking and evaluate the entire message in one call."),
      })
      .describe("Chunking disabled."),
    z
      .strictObject({
        enabled: z
          .literal(true)
          .describe("Enable overlapping long-message chunking to catch buried attacks in long texts."),
        minWordsToSplit: z
          .number()
          .int()
          .min(20)
          .describe("Only split messages strictly exceeding this word count (recommended: 500)."),
        maxWords: z
          .number()
          .int()
          .min(20)
          .describe("Maximum body words per chunk window (recommended: 380)."),
        overlapWords: z
          .number()
          .int()
          .min(0)
          .describe(
            "Approximate trailing words overlapped between consecutive chunks; must be strictly less than maxWords (recommended: 90).",
          ),
        includeOpeningHeader: z
          .boolean()
          .describe(
            "Prefix each chunk with a 1-line framing note quoting the opening ~18 words so middle chunks retain document context (recommended: true).",
          ),
      })
      .describe("Chunking enabled with explicit window parameters."),
  ])
  .describe("Long-message overlapping chunking policy.");
export type ChunkLongMessagesConfig = z.infer<typeof chunkLongMessagesConfigSchema>;

export const preprocessingConfigSchema = z
  .strictObject({
    decodeHiddenEncodings: z
      .boolean()
      .describe(
        "Run deterministic non-blocking pre-decoding (Unicode Tags, zero-width obfuscation, base64, hex ASCII, 8-bit binary ASCII, explicit ROT13) before scoring.",
      ),
    chunkLongMessages: chunkLongMessagesConfigSchema,
  })
  .describe("Deterministic preprocessing controls applied prior to System-1 probe queries.");
export type PreprocessingConfig = z.infer<typeof preprocessingConfigSchema>;
