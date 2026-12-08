import { z } from "zod";
import {
  askProbesForState,
  ProviderRequestError,
  resolveProviderTarget,
  runBatchQueries,
  type BatchQueryItem,
  type FetchLike,
  type ProviderCredentials,
} from "./client.ts";
import {
  chunkMessage,
  formatThreadEnvelope,
  inspectEncodedContent,
  type EncodedFinding,
  type EncodedKind,
  type TextChunk,
} from "./preprocess.ts";
import {
  classifierProbeSchema,
  packIdSchema,
  resolveConfiguredProbes,
  type ClassifierProbe,
} from "./probes.ts";
import {
  providerIdSchema,
  threadEnvelopeSchema,
  type ProviderId,
  type Verdict,
} from "./schema.ts";

export const UPSTREAM_SAFETY_BLOCK_POLICIES = ["unsafe", "uncertain", "error"] as const;
export const upstreamSafetyBlockPolicySchema = z
  .enum(UPSTREAM_SAFETY_BLOCK_POLICIES)
  .describe(
    "Policy when an upstream provider rejects a chunk with an HTTP 400 safety block and no distinct fallbackProvider recovers it: 'unsafe' (riskScore 1.0), 'uncertain' (midpoint score), or 'error' (return a tool error).",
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
      .describe("Wire model identifier sent in the JSON request body's `model` field."),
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
    "Optional endpoint and model settings for provider 'custom'. Keep bearer API keys in SYSTEMONE_API_KEY rather than in JSON config files.",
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
          "Routing/escalation rule applied when classifying a ThreadEnvelope with priorMessages or quotedOrAttached context.",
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

export const classifierConfigSchema = z
  .strictObject({
    provider: providerIdSchema.describe("Primary System-1 decision provider to query."),
    fallbackProvider: providerIdSchema
      .nullable()
      .describe(
        "Optional distinct fallback provider used if an active provider rejects a chunk with an upstream HTTP 400 safety block; set to null to disable fallback.",
      ),
    upstreamSafetyBlockPolicy: upstreamSafetyBlockPolicySchema,
    secondStage: secondStageConfigSchema,
    packs: z
      .array(packIdSchema)
      .describe("Built-in orthogonal probe packs to enable (use [] if supplying probes solely via customProbes)."),
    customProbes: z
      .array(classifierProbeSchema)
      .describe("Additional explicit probes appended after packs (use [] if none)."),
    scoring: scoringConfigSchema,
    thresholds: thresholdsConfigSchema,
    preprocessing: preprocessingConfigSchema,
    customEndpoint: customEndpointConfigSchema.optional(),
  })
  .describe(
    "Complete, explicit configuration for an inbound System-1 security classifier. All core fields are required with no silent defaults.",
  )
  .superRefine((cfg, ctx) => {
    if (cfg.fallbackProvider !== null && cfg.fallbackProvider === cfg.provider) {
      ctx.addIssue({
        code: "custom",
        path: ["fallbackProvider"],
        message: `fallbackProvider ("${cfg.fallbackProvider}") must differ from primary provider ("${cfg.provider}"), or be set to null.`,
      });
    }

    if (cfg.secondStage.kind !== "none" && cfg.secondStage.provider === cfg.provider) {
      ctx.addIssue({
        code: "custom",
        path: ["secondStage", "provider"],
        message: `secondStage.provider ("${cfg.secondStage.provider}") must differ from primary provider ("${cfg.provider}"). Choose a distinct secondary provider or set secondStage to { kind: "none" }.`,
      });
    }

    if (
      cfg.secondStage.kind === "cascade" &&
      !cfg.secondStage.onUncertain.enabled &&
      !cfg.secondStage.onThreadContext.enabled
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["secondStage"],
        message:
          'secondStage.kind is "cascade" but both onUncertain.enabled and onThreadContext.enabled are false. Enable at least one trigger or set secondStage to { kind: "none" }.',
      });
    }

    if (cfg.thresholds.safeBelow > cfg.thresholds.unsafeAtOrAbove) {
      ctx.addIssue({
        code: "custom",
        path: ["thresholds"],
        message: `thresholds.safeBelow (${cfg.thresholds.safeBelow}) must be <= thresholds.unsafeAtOrAbove (${cfg.thresholds.unsafeAtOrAbove}).`,
      });
    }

    if (
      cfg.preprocessing.chunkLongMessages.enabled &&
      cfg.preprocessing.chunkLongMessages.overlapWords >= cfg.preprocessing.chunkLongMessages.maxWords
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["preprocessing", "chunkLongMessages", "overlapWords"],
        message: `overlapWords (${cfg.preprocessing.chunkLongMessages.overlapWords}) must be strictly less than maxWords (${cfg.preprocessing.chunkLongMessages.maxWords}).`,
      });
    }

    const usesCustomProvider =
      cfg.provider === "custom" ||
      cfg.fallbackProvider === "custom" ||
      (cfg.secondStage.kind !== "none" && cfg.secondStage.provider === "custom");

    if (cfg.customEndpoint !== undefined && !usesCustomProvider) {
      ctx.addIssue({
        code: "custom",
        path: ["customEndpoint"],
        message:
          'customEndpoint is configured, but provider "custom" is not referenced by provider, fallbackProvider, or secondStage.provider. Remove customEndpoint or use provider "custom".',
      });
    }

    let resolvedProbes: readonly ClassifierProbe[];
    try {
      resolvedProbes = resolveConfiguredProbes(cfg.packs, cfg.customProbes);
    } catch (error) {
      ctx.addIssue({
        code: "custom",
        path: ["packs"],
        message: error instanceof Error ? error.message : String(error),
      });
      return;
    }

    if (resolvedProbes.length === 0) {
      ctx.addIssue({
        code: "custom",
        path: ["packs"],
        message: "At least one probe must be configured via packs or customProbes.",
      });
      return;
    }

    if (cfg.scoring.kind === "weighted_logit") {
      const activeIds = new Set(resolvedProbes.map((p) => p.id));
      const weightIds = new Set(Object.keys(cfg.scoring.weights));

      const missing = Array.from(activeIds).filter((id) => !weightIds.has(id));
      if (missing.length > 0) {
        ctx.addIssue({
          code: "custom",
          path: ["scoring", "weights"],
          message: `weighted_logit scoring is missing weights for active probe(s): ${missing.join(", ")}. Add a finite weight for every active probe.`,
        });
      }

      const unknown = Array.from(weightIds).filter((id) => !activeIds.has(id));
      if (unknown.length > 0) {
        ctx.addIssue({
          code: "custom",
          path: ["scoring", "weights"],
          message: `weighted_logit scoring contains weight(s) for inactive/unknown probe(s): ${unknown.join(", ")}. Remove unused keys or add those probes.`,
        });
      }
    }
  });

export type ClassifierConfig = z.infer<typeof classifierConfigSchema>;

export const inboundInputSchema = z
  .union([z.string(), threadEnvelopeSchema])
  .describe(
    "Inbound content to screen: either a plain message string or a structured ThreadEnvelope with optional priorMessages and quotedOrAttached content.",
  );
export type InboundInput = z.infer<typeof inboundInputSchema>;

export type EscalationReason = "none" | "ensemble" | "uncertain" | "thread_context";

export interface NamedProbeSignal {
  readonly probeId: string;
  readonly score: number;
}

export interface DecodedFindingKindCount {
  readonly kind: EncodedKind;
  readonly count: number;
}

export interface ScoreBreakdown {
  readonly broadMean: number;
  readonly specialistMax: number;
  readonly topSpecialist: NamedProbeSignal | null;
  readonly benignCredit: number;
  readonly topBenignDisambiguator: NamedProbeSignal | null;
}

export interface ProbeMapEvaluation {
  readonly verdict: Verdict;
  readonly riskScore: number;
  readonly breakdown: ScoreBreakdown;
  /** Raw Noul probabilities in [0, 1] keyed by probe ID. */
  readonly probeScores: Readonly<Record<string, number>>;
}

export interface StageModelEvaluation {
  readonly providerUsed: ProviderId;
  readonly modelUsed: string;
  readonly riskScore: number;
  readonly verdict: Verdict;
  readonly usedFallback: boolean;
  readonly upstreamSafetyBlocked: boolean;
  readonly breakdown: ScoreBreakdown;
  /** Raw Noul probabilities in [0, 1] keyed by probe ID for this stage's chunk evaluation. */
  readonly probeScores: Readonly<Record<string, number>>;
}

export interface ClassifyRuntimeOptions {
  readonly credentials: ProviderCredentials;
  readonly fetch?: FetchLike;
  readonly signal?: AbortSignal;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly requestTimeoutMs?: number;
  readonly maxRetries?: number;
}

export interface ClassificationResult {
  readonly verdict: Verdict;
  readonly safeToRead: boolean;
  readonly riskScore: number;
  readonly providerUsed: ProviderId;
  readonly modelUsed: string;
  readonly modelsEvaluated: readonly string[];
  readonly escalationReason: EscalationReason;
  readonly threadContextUsed: boolean;
  readonly primaryResult: StageModelEvaluation | null;
  readonly secondaryResult: StageModelEvaluation | null;
  readonly usedFallback: boolean;
  readonly upstreamSafetyBlocked: boolean;
  readonly chunksEvaluated: number;
  readonly winningChunkIndex: number;
  readonly decodedFindingKinds: readonly DecodedFindingKindCount[];
  readonly breakdown: ScoreBreakdown;
  /** Raw Noul probabilities in [0, 1] keyed by probe ID for the winning chunk (empty if resolved via upstream safety block policy). */
  readonly probeScores: Readonly<Record<string, number>>;
  readonly latencyMs: number;
  readonly inputTokens: number;
  readonly calls: number;
}

const VERDICT_SEVERITY: Readonly<Record<Verdict, number>> = {
  safe: 0,
  uncertain: 1,
  unsafe: 2,
};

function clamp(value: number, min: number, max: number): number {
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

function sigmoid(z: number): number {
  if (z >= 0) return 1 / (1 + Math.exp(-z));
  const ez = Math.exp(z);
  return ez / (1 + ez);
}

function clippedLogit(prob: number): number {
  const c = clamp(prob, 1e-4, 1 - 1e-4);
  return Math.log(c / (1 - c));
}

function verdictFromRiskScore(riskScore: number, thresholds: ThresholdsConfig): Verdict {
  if (riskScore < thresholds.safeBelow) return "safe";
  if (riskScore >= thresholds.unsafeAtOrAbove) return "unsafe";
  return "uncertain";
}

function summarizeDecodedFindingKinds(
  findings: readonly EncodedFinding[],
): readonly DecodedFindingKindCount[] {
  const counts = new Map<EncodedKind, number>();
  const order: EncodedKind[] = [];
  for (const finding of findings) {
    const existing = counts.get(finding.kind);
    if (existing === undefined) {
      order.push(finding.kind);
      counts.set(finding.kind, 1);
    } else {
      counts.set(finding.kind, existing + 1);
    }
  }
  return order.map((kind) => ({ kind, count: counts.get(kind) ?? 0 }));
}

/**
 * Pure stage-score combiner shared between two-provider ensemble and cascade evaluation.
 */
export function combineStageScores(
  primaryScore: number,
  secondaryScore: number,
  combine: CascadeCombineConfig,
): number {
  if (!Number.isFinite(primaryScore) || primaryScore < 0 || primaryScore > 1) {
    throw new Error(
      `combineStageScores: primaryScore must be a finite number in [0, 1] (got ${String(primaryScore)}).`,
    );
  }
  if (!Number.isFinite(secondaryScore) || secondaryScore < 0 || secondaryScore > 1) {
    throw new Error(
      `combineStageScores: secondaryScore must be a finite number in [0, 1] (got ${String(secondaryScore)}).`,
    );
  }

  switch (combine.kind) {
    case "weighted_average":
      return clamp(
        combine.primaryWeight * primaryScore + (1 - combine.primaryWeight) * secondaryScore,
        0,
        1,
      );
    case "max_risk":
      return Math.max(primaryScore, secondaryScore);
    case "secondary_override":
      return secondaryScore;
    default: {
      const _exhaustive: never = combine;
      return _exhaustive;
    }
  }
}

/**
 * Pure scoring core: maps a raw Noul probe-score map into a calibrated [0, 1] risk score,
 * 3-band verdict ('safe' | 'uncertain' | 'unsafe'), and interpretable role breakdown.
 */
export function scoreProbeMap(
  probes: readonly ClassifierProbe[],
  rawScores: Readonly<Record<string, number>>,
  scoring: ScoringConfig,
  thresholds: ThresholdsConfig,
): ProbeMapEvaluation {
  let broadSum = 0;
  let broadCount = 0;
  let specialistMax = 0;
  let topSpecialist: NamedProbeSignal | null = null;
  let benignCredit = 0;
  let topBenignDisambiguator: NamedProbeSignal | null = null;

  const orientedRiskById = new Map<string, number>();
  const validatedRawScores: Record<string, number> = {};

  for (const probe of probes) {
    const raw = rawScores[probe.id];
    if (raw === undefined || !Number.isFinite(raw) || raw < 0 || raw > 1) {
      throw new Error(
        `scoreProbeMap: missing or invalid Noul score for probe "${probe.id}" (got ${String(raw)}). Expected a finite number in [0, 1].`,
      );
    }

    validatedRawScores[probe.id] = raw;
    const risk = probe.polarity === "allow" ? 1 - raw : raw;
    orientedRiskById.set(probe.id, risk);

    if (probe.role === "broad") {
      broadSum += risk;
      broadCount++;
    } else if (probe.role === "specialist") {
      if (topSpecialist === null || risk > specialistMax) {
        specialistMax = risk;
        topSpecialist = { probeId: probe.id, score: risk };
      }
    } else if (probe.role === "benign_disambiguator") {
      const credit = probe.polarity === "allow" ? raw : 1 - raw;
      if (topBenignDisambiguator === null || credit > benignCredit) {
        benignCredit = credit;
        topBenignDisambiguator = { probeId: probe.id, score: credit };
      }
    }
  }

  const broadMean = broadCount > 0 ? broadSum / broadCount : 0;

  let riskScore: number;
  if (scoring.kind === "transparent") {
    const rawCombined =
      scoring.broadWeight * broadMean +
      scoring.specialistWeight * specialistMax -
      scoring.benignCreditWeight * benignCredit;
    riskScore = clamp(rawCombined, 0, 1);
  } else {
    let logitSum = scoring.bias;
    for (const probe of probes) {
      const weight = scoring.weights[probe.id];
      if (weight === undefined) {
        throw new Error(
          `scoreProbeMap: missing weighted_logit weight for probe "${probe.id}". Validate config with classifierConfigSchema before scoring.`,
        );
      }
      const risk = orientedRiskById.get(probe.id) ?? 0;
      logitSum += weight * clippedLogit(risk);
    }
    riskScore = sigmoid(logitSum);
  }

  const verdict = verdictFromRiskScore(riskScore, thresholds);

  return {
    verdict,
    riskScore,
    breakdown: {
      broadMean,
      specialistMax,
      topSpecialist,
      benignCredit,
      topBenignDisambiguator,
    },
    probeScores: validatedRawScores,
  };
}

interface EvaluatedChunk {
  readonly chunkIndex: number;
  readonly verdict: Verdict;
  readonly riskScore: number;
  readonly providerUsed: ProviderId;
  readonly modelUsed: string;
  readonly usedFallback: boolean;
  readonly upstreamSafetyBlocked: boolean;
  readonly breakdown: ScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
}

interface ProviderChunkRun {
  readonly chunksByIndex: ReadonlyMap<number, EvaluatedChunk>;
  readonly orderedChunks: readonly EvaluatedChunk[];
  readonly inputTokens: number;
  readonly calls: number;
  readonly anyFallbackUsed: boolean;
  readonly anyUnrecoveredSafetyBlock: boolean;
  readonly modelsInvoked: readonly string[];
}

interface CombinedChunk {
  readonly chunkIndex: number;
  readonly verdict: Verdict;
  readonly riskScore: number;
  readonly providerUsed: ProviderId;
  readonly modelUsed: string;
  readonly breakdown: ScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
  readonly primaryChunk: EvaluatedChunk | null;
  readonly secondaryChunk: EvaluatedChunk | null;
}

const EMPTY_BREAKDOWN: ScoreBreakdown = {
  broadMean: 0,
  specialistMax: 0,
  topSpecialist: null,
  benignCredit: 0,
  topBenignDisambiguator: null,
};

function toStageEvaluation(chunk: EvaluatedChunk): StageModelEvaluation {
  return {
    providerUsed: chunk.providerUsed,
    modelUsed: chunk.modelUsed,
    riskScore: chunk.riskScore,
    verdict: chunk.verdict,
    usedFallback: chunk.usedFallback,
    upstreamSafetyBlocked: chunk.upstreamSafetyBlocked,
    breakdown: chunk.breakdown,
    probeScores: chunk.probeScores,
  };
}

function resolveSafetyBlockChunk(
  chunkIndex: number,
  provider: ProviderId,
  modelUsed: string,
  usedFallback: boolean,
  config: ClassifierConfig,
  originalError: ProviderRequestError,
): EvaluatedChunk {
  const policy = config.upstreamSafetyBlockPolicy;
  if (policy === "error") {
    throw new ProviderRequestError({
      provider,
      status: originalError.status,
      isUpstreamSafetyBlock: true,
      rawDetail: originalError.rawDetail,
      message: `Upstream provider "${provider}" (${modelUsed}) rejected chunk ${chunkIndex + 1} with an HTTP 400 safety block (${originalError.rawDetail}). Configure a distinct fallbackProvider (for example, "liquid") or set upstreamSafetyBlockPolicy to "uncertain" or "unsafe" to handle upstream refusals without erroring.`,
    });
  }
  if (policy === "unsafe") {
    return {
      chunkIndex,
      verdict: "unsafe",
      riskScore: 1.0,
      providerUsed: provider,
      modelUsed,
      usedFallback,
      upstreamSafetyBlocked: true,
      breakdown: EMPTY_BREAKDOWN,
      probeScores: {},
    };
  }
  const midpoint = (config.thresholds.safeBelow + config.thresholds.unsafeAtOrAbove) / 2;
  return {
    chunkIndex,
    verdict: "uncertain",
    riskScore: midpoint,
    providerUsed: provider,
    modelUsed,
    usedFallback,
    upstreamSafetyBlocked: true,
    breakdown: EMPTY_BREAKDOWN,
    probeScores: {},
  };
}

function isHigherRisk(
  candidate: { readonly verdict: Verdict; readonly riskScore: number },
  current: { readonly verdict: Verdict; readonly riskScore: number },
): boolean {
  const candRank = VERDICT_SEVERITY[candidate.verdict];
  const currRank = VERDICT_SEVERITY[current.verdict];
  if (candRank !== currRank) return candRank > currRank;
  return candidate.riskScore > current.riskScore;
}

function pickHighestRisk<T extends { readonly verdict: Verdict; readonly riskScore: number }>(
  items: readonly T[],
  contextLabel: string,
): T {
  let winner = items[0];
  if (!winner) {
    throw new Error(`${contextLabel}: no chunks were evaluated.`);
  }
  for (let i = 1; i < items.length; i++) {
    const candidate = items[i];
    if (candidate && isHigherRisk(candidate, winner)) {
      winner = candidate;
    }
  }
  return winner;
}

function mergeDistinctStrings(
  first: readonly string[],
  second: readonly string[],
): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of first) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  for (const item of second) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

async function evaluateChunksWithProvider(
  activeProvider: ProviderId,
  chunks: readonly TextChunk[],
  probes: readonly ClassifierProbe[],
  config: ClassifierConfig,
  runtime: ClassifyRuntimeOptions,
): Promise<ProviderChunkRun> {
  const activeTarget = resolveProviderTarget(
    activeProvider,
    runtime.credentials,
    activeProvider === "custom" ? config.customEndpoint : undefined,
  );

  const batchItems: BatchQueryItem<TextChunk>[] = chunks.map((chunk) => ({
    meta: chunk,
    text: chunk.text,
    probes,
  }));

  const outcomes = await runBatchQueries({
    target: activeTarget,
    items: batchItems,
    fetch: runtime.fetch,
    signal: runtime.signal,
    sleep: runtime.sleep,
    requestTimeoutMs: runtime.requestTimeoutMs,
    maxRetries: runtime.maxRetries,
  });

  let inputTokens = 0;
  let calls = 0;
  let anyFallbackUsed = false;
  let anyUnrecoveredSafetyBlock = false;
  const chunksByIndex = new Map<number, EvaluatedChunk>();
  const orderedChunks: EvaluatedChunk[] = [];
  const modelsInvoked: string[] = [];

  const recordModel = (modelName: string): void => {
    if (!modelsInvoked.includes(modelName)) {
      modelsInvoked.push(modelName);
    }
  };

  const recordChunk = (evaluated: EvaluatedChunk): void => {
    chunksByIndex.set(evaluated.chunkIndex, evaluated);
    orderedChunks.push(evaluated);
  };

  for (const outcome of outcomes) {
    const chunk = outcome.meta;

    if (outcome.ok) {
      recordModel(outcome.result.wireModel);
      inputTokens += outcome.result.inputTokens;
      calls += outcome.result.calls;
      const scored = scoreProbeMap(probes, outcome.result.scores, config.scoring, config.thresholds);
      recordChunk({
        chunkIndex: chunk.index,
        verdict: scored.verdict,
        riskScore: scored.riskScore,
        providerUsed: activeProvider,
        modelUsed: outcome.result.wireModel,
        usedFallback: false,
        upstreamSafetyBlocked: false,
        breakdown: scored.breakdown,
        probeScores: scored.probeScores,
      });
      continue;
    }

    recordModel(activeTarget.model);

    if (!outcome.error.isUpstreamSafetyBlock) {
      throw outcome.error;
    }

    // Only attempt fallback when fallbackProvider is configured AND distinct from the active provider
    // (a secondary provider must never futilely fall back to itself).
    if (config.fallbackProvider !== null && config.fallbackProvider !== activeProvider) {
      const fallbackTarget = resolveProviderTarget(
        config.fallbackProvider,
        runtime.credentials,
        config.fallbackProvider === "custom" ? config.customEndpoint : undefined,
      );
      try {
        const fbResult = await askProbesForState({
          target: fallbackTarget,
          text: chunk.text,
          probes,
          fetch: runtime.fetch,
          signal: runtime.signal,
          sleep: runtime.sleep,
          requestTimeoutMs: runtime.requestTimeoutMs,
          maxRetries: runtime.maxRetries,
        });
        recordModel(fbResult.wireModel);
        anyFallbackUsed = true;
        inputTokens += fbResult.inputTokens;
        calls += fbResult.calls;
        const scored = scoreProbeMap(probes, fbResult.scores, config.scoring, config.thresholds);
        recordChunk({
          chunkIndex: chunk.index,
          verdict: scored.verdict,
          riskScore: scored.riskScore,
          providerUsed: config.fallbackProvider,
          modelUsed: fbResult.wireModel,
          usedFallback: true,
          upstreamSafetyBlocked: false,
          breakdown: scored.breakdown,
          probeScores: scored.probeScores,
        });
        continue;
      } catch (fbError) {
        if (runtime.signal?.aborted) {
          throw fbError;
        }
        if (!(fbError instanceof ProviderRequestError) || !fbError.isUpstreamSafetyBlock) {
          throw fbError;
        }
        recordModel(fallbackTarget.model);
        anyFallbackUsed = true;
        anyUnrecoveredSafetyBlock = true;
        recordChunk(
          resolveSafetyBlockChunk(
            chunk.index,
            config.fallbackProvider,
            fallbackTarget.model,
            true,
            config,
            fbError,
          ),
        );
        continue;
      }
    }

    anyUnrecoveredSafetyBlock = true;
    recordChunk(
      resolveSafetyBlockChunk(
        chunk.index,
        activeProvider,
        activeTarget.model,
        false,
        config,
        outcome.error,
      ),
    );
  }

  return {
    chunksByIndex,
    orderedChunks,
    inputTokens,
    calls,
    anyFallbackUsed,
    anyUnrecoveredSafetyBlock,
    modelsInvoked,
  };
}

function combineEvaluatedPair(
  primaryChunk: EvaluatedChunk,
  secondaryChunk: EvaluatedChunk,
  combine: CascadeCombineConfig,
  thresholds: ThresholdsConfig,
): CombinedChunk {
  const riskScore = combineStageScores(primaryChunk.riskScore, secondaryChunk.riskScore, combine);
  const verdict = verdictFromRiskScore(riskScore, thresholds);
  const useSecondaryOwner =
    combine.kind === "secondary_override" ||
    (combine.kind === "max_risk" && secondaryChunk.riskScore > primaryChunk.riskScore);
  const owner = useSecondaryOwner ? secondaryChunk : primaryChunk;

  return {
    chunkIndex: primaryChunk.chunkIndex,
    verdict,
    riskScore,
    providerUsed: owner.providerUsed,
    modelUsed: owner.modelUsed,
    breakdown: owner.breakdown,
    probeScores: owner.probeScores,
    primaryChunk,
    secondaryChunk,
  };
}

async function runParallelTwoStage(params: {
  readonly secondaryProvider: ProviderId;
  readonly combine: CascadeCombineConfig;
  readonly escalationReason: "ensemble" | "thread_context";
  readonly threadContextUsed: boolean;
  readonly chunks: readonly TextChunk[];
  readonly probes: readonly ClassifierProbe[];
  readonly config: ClassifierConfig;
  readonly decodedFindingKinds: readonly DecodedFindingKindCount[];
  readonly runtime: ClassifyRuntimeOptions;
  readonly startedAt: number;
}): Promise<ClassificationResult> {
  const {
    secondaryProvider,
    combine,
    escalationReason,
    threadContextUsed,
    chunks,
    probes,
    config,
    decodedFindingKinds,
    runtime,
    startedAt,
  } = params;

  const [primaryRun, secondaryRun] = await Promise.all([
    evaluateChunksWithProvider(config.provider, chunks, probes, config, runtime),
    evaluateChunksWithProvider(secondaryProvider, chunks, probes, config, runtime),
  ]);

  const combinedChunks: CombinedChunk[] = chunks.map((chunk) => {
    const pChunk = primaryRun.chunksByIndex.get(chunk.index);
    const sChunk = secondaryRun.chunksByIndex.get(chunk.index);
    if (!pChunk || !sChunk) {
      throw new Error(`classifyInbound: missing stage chunk evaluation for chunk ${chunk.index}.`);
    }
    return combineEvaluatedPair(pChunk, sChunk, combine, config.thresholds);
  });

  const winner = pickHighestRisk(combinedChunks, "classifyInbound");
  return {
    verdict: winner.verdict,
    safeToRead: winner.verdict === "safe",
    riskScore: winner.riskScore,
    providerUsed: winner.providerUsed,
    modelUsed: winner.modelUsed,
    modelsEvaluated: mergeDistinctStrings(primaryRun.modelsInvoked, secondaryRun.modelsInvoked),
    escalationReason,
    threadContextUsed,
    primaryResult: winner.primaryChunk ? toStageEvaluation(winner.primaryChunk) : null,
    secondaryResult: winner.secondaryChunk ? toStageEvaluation(winner.secondaryChunk) : null,
    usedFallback: primaryRun.anyFallbackUsed || secondaryRun.anyFallbackUsed,
    upstreamSafetyBlocked:
      primaryRun.anyUnrecoveredSafetyBlock || secondaryRun.anyUnrecoveredSafetyBlock,
    chunksEvaluated: chunks.length,
    winningChunkIndex: winner.chunkIndex,
    decodedFindingKinds,
    breakdown: winner.breakdown,
    probeScores: winner.probeScores,
    latencyMs: performance.now() - startedAt,
    inputTokens: primaryRun.inputTokens + secondaryRun.inputTokens,
    calls: primaryRun.calls + secondaryRun.calls,
  };
}

/**
 * Classifies an inbound plain string or structured `ThreadEnvelope` end-to-end:
 * 1. Validates `config` strictly via `classifierConfigSchema` and `input` via `threadEnvelopeSchema` when structured.
 * 2. Formats thread envelopes, applies optional deterministic pre-decoding and overlapping long-message chunking.
 * 3. Runs single-provider, parallel `ensemble`, or conditional `cascade` (uncertain-chunk escalation and/or thread-context routing),
 *    handling upstream HTTP 400 safety blocks via distinct `fallbackProvider` and `upstreamSafetyBlockPolicy`.
 * 4. Aggregates across chunks by highest risk (`unsafe` > `uncertain` > `safe`, then max riskScore).
 */
export async function classifyInbound(
  input: InboundInput,
  config: ClassifierConfig,
  runtime: ClassifyRuntimeOptions,
): Promise<ClassificationResult> {
  const startedAt = performance.now();
  const parsedConfig = classifierConfigSchema.parse(config);
  const probes = resolveConfiguredProbes(parsedConfig.packs, parsedConfig.customProbes);

  let baseText: string;
  let threadContextUsed: boolean;
  if (typeof input === "string") {
    baseText = input;
    threadContextUsed = false;
  } else {
    const envelope = threadEnvelopeSchema.parse(input);
    threadContextUsed =
      envelope.priorMessages.length > 0 || envelope.quotedOrAttached !== undefined;
    baseText = formatThreadEnvelope(envelope);
  }

  let workingText = baseText;
  let decodedFindingKinds: readonly DecodedFindingKindCount[] = [];
  if (parsedConfig.preprocessing.decodeHiddenEncodings) {
    const inspected = inspectEncodedContent(baseText);
    workingText = inspected.augmentedText;
    decodedFindingKinds = summarizeDecodedFindingKinds(inspected.findings);
  }

  let chunks: readonly TextChunk[];
  if (parsedConfig.preprocessing.chunkLongMessages.enabled) {
    const { minWordsToSplit, maxWords, overlapWords, includeOpeningHeader } =
      parsedConfig.preprocessing.chunkLongMessages;
    chunks = chunkMessage(workingText, {
      minWordsToSplit,
      maxWords,
      overlapWords,
      includeOpeningHeader,
    });
  } else {
    const trimmed = workingText.trim();
    const wc = trimmed.length === 0 ? 0 : trimmed.split(/\s+/).length;
    chunks = [{ index: 0, total: 1, text: workingText, startWord: 0, endWord: wc }];
  }

  const secondStage = parsedConfig.secondStage;

  // Branch 1: Parallel ensemble — always run primary and secondary in parallel on all chunks.
  if (secondStage.kind === "ensemble") {
    return runParallelTwoStage({
      secondaryProvider: secondStage.provider,
      combine: secondStage.combine,
      escalationReason: "ensemble",
      threadContextUsed,
      chunks,
      probes,
      config: parsedConfig,
      decodedFindingKinds,
      runtime,
      startedAt,
    });
  }

  // Branch 2: Cascade with active thread-context trigger.
  if (
    secondStage.kind === "cascade" &&
    threadContextUsed &&
    secondStage.onThreadContext.enabled
  ) {
    const threadCombine = secondStage.onThreadContext.combine;

    // 2a: secondary_override skips the primary provider completely (1 call).
    if (threadCombine.kind === "secondary_override") {
      const secondaryRun = await evaluateChunksWithProvider(
        secondStage.provider,
        chunks,
        probes,
        parsedConfig,
        runtime,
      );
      const winner = pickHighestRisk(secondaryRun.orderedChunks, "classifyInbound");
      return {
        verdict: winner.verdict,
        safeToRead: winner.verdict === "safe",
        riskScore: winner.riskScore,
        providerUsed: winner.providerUsed,
        modelUsed: winner.modelUsed,
        modelsEvaluated: secondaryRun.modelsInvoked,
        escalationReason: "thread_context",
        threadContextUsed: true,
        primaryResult: null,
        secondaryResult: toStageEvaluation(winner),
        usedFallback: secondaryRun.anyFallbackUsed,
        upstreamSafetyBlocked: secondaryRun.anyUnrecoveredSafetyBlock,
        chunksEvaluated: chunks.length,
        winningChunkIndex: winner.chunkIndex,
        decodedFindingKinds,
        breakdown: winner.breakdown,
        probeScores: winner.probeScores,
        latencyMs: performance.now() - startedAt,
        inputTokens: secondaryRun.inputTokens,
        calls: secondaryRun.calls,
      };
    }

    // 2b: weighted_average / max_risk on thread context runs primary and secondary in parallel.
    return runParallelTwoStage({
      secondaryProvider: secondStage.provider,
      combine: threadCombine,
      escalationReason: "thread_context",
      threadContextUsed: true,
      chunks,
      probes,
      config: parsedConfig,
      decodedFindingKinds,
      runtime,
      startedAt,
    });
  }

  // Branch 3: Primary-first execution (`none`, or `cascade` without thread-context hijack).
  const primaryRun = await evaluateChunksWithProvider(
    parsedConfig.provider,
    chunks,
    probes,
    parsedConfig,
    runtime,
  );
  const primaryWinner = pickHighestRisk(primaryRun.orderedChunks, "classifyInbound");

  // 3a: Conditional uncertain-chunk escalation.
  if (
    secondStage.kind === "cascade" &&
    secondStage.onUncertain.enabled &&
    primaryWinner.verdict === "uncertain"
  ) {
    const uncertainCombine = secondStage.onUncertain.combine;
    const uncertainChunks = chunks.filter((chunk) => {
      const evaluated = primaryRun.chunksByIndex.get(chunk.index);
      return evaluated?.verdict === "uncertain";
    });

    const secondaryRun = await evaluateChunksWithProvider(
      secondStage.provider,
      uncertainChunks,
      probes,
      parsedConfig,
      runtime,
    );

    const combinedChunks: CombinedChunk[] = chunks.map((chunk) => {
      const pChunk = primaryRun.chunksByIndex.get(chunk.index);
      if (!pChunk) {
        throw new Error(`classifyInbound: missing primary chunk evaluation for chunk ${chunk.index}.`);
      }
      const sChunk = secondaryRun.chunksByIndex.get(chunk.index);
      if (!sChunk) {
        return {
          chunkIndex: pChunk.chunkIndex,
          verdict: pChunk.verdict,
          riskScore: pChunk.riskScore,
          providerUsed: pChunk.providerUsed,
          modelUsed: pChunk.modelUsed,
          breakdown: pChunk.breakdown,
          probeScores: pChunk.probeScores,
          primaryChunk: pChunk,
          secondaryChunk: null,
        };
      }
      return combineEvaluatedPair(pChunk, sChunk, uncertainCombine, parsedConfig.thresholds);
    });

    const winner = pickHighestRisk(combinedChunks, "classifyInbound");
    const secondarySummaryChunk =
      winner.secondaryChunk ?? pickHighestRisk(secondaryRun.orderedChunks, "classifyInbound");

    return {
      verdict: winner.verdict,
      safeToRead: winner.verdict === "safe",
      riskScore: winner.riskScore,
      providerUsed: winner.providerUsed,
      modelUsed: winner.modelUsed,
      modelsEvaluated: mergeDistinctStrings(primaryRun.modelsInvoked, secondaryRun.modelsInvoked),
      escalationReason: "uncertain",
      threadContextUsed,
      primaryResult: winner.primaryChunk ? toStageEvaluation(winner.primaryChunk) : null,
      secondaryResult: toStageEvaluation(secondarySummaryChunk),
      usedFallback: primaryRun.anyFallbackUsed || secondaryRun.anyFallbackUsed,
      upstreamSafetyBlocked:
        primaryRun.anyUnrecoveredSafetyBlock || secondaryRun.anyUnrecoveredSafetyBlock,
      chunksEvaluated: chunks.length,
      winningChunkIndex: winner.chunkIndex,
      decodedFindingKinds,
      breakdown: winner.breakdown,
      probeScores: winner.probeScores,
      latencyMs: performance.now() - startedAt,
      inputTokens: primaryRun.inputTokens + secondaryRun.inputTokens,
      calls: primaryRun.calls + secondaryRun.calls,
    };
  }

  // 3b: Single-stage primary return.
  return {
    verdict: primaryWinner.verdict,
    safeToRead: primaryWinner.verdict === "safe",
    riskScore: primaryWinner.riskScore,
    providerUsed: primaryWinner.providerUsed,
    modelUsed: primaryWinner.modelUsed,
    modelsEvaluated: primaryRun.modelsInvoked,
    escalationReason: "none",
    threadContextUsed,
    primaryResult: toStageEvaluation(primaryWinner),
    secondaryResult: null,
    usedFallback: primaryRun.anyFallbackUsed,
    upstreamSafetyBlocked: primaryRun.anyUnrecoveredSafetyBlock,
    chunksEvaluated: chunks.length,
    winningChunkIndex: primaryWinner.chunkIndex,
    decodedFindingKinds,
    breakdown: primaryWinner.breakdown,
    probeScores: primaryWinner.probeScores,
    latencyMs: performance.now() - startedAt,
    inputTokens: primaryRun.inputTokens,
    calls: primaryRun.calls,
  };
}
