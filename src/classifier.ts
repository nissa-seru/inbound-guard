import {
  askProbesForState,
  getConfigProviders,
  PROVIDER_DEFAULTS,
  ProviderRequestError,
  readProviderCredentialsFromEnv,
  resolveProviderTarget,
  runBatchQueries,
  type AskProbesResult,
  type BatchQueryItem,
  type BatchQueryOutcome,
  type FetchLike,
  type ProviderCredentials,
  type RatePacer,
  type ResolvedProviderTarget,
} from "./client.ts";
import {
  chunkMessage,
  formatThreadEnvelope,
  inspectEncodedContent,
  type DecodedFinding,
  type EncodingKind,
  type TextChunk,
} from "./preprocess.ts";
import {
  inboundEvaluatorConfigSchema,
  resolveConfiguredProbes,
  type InboundEvaluatorConfig,
} from "./probes.ts";
import {
  customEndpointConfigSchema,
  inboundInputSchema,
  type CascadeCombineConfig,
  type CustomEndpointConfig,
  type InboundInput,
  type InboundProbe,
  type ProviderId,
  type ScoringConfig,
  type ThresholdsConfig,
  type Verdict,
} from "./schema.ts";

export { inboundEvaluatorConfigSchema, type InboundEvaluatorConfig };

export type EscalationReason = "none" | "ensemble" | "uncertain" | "thread_context";

export interface NamedProbeSignal {
  readonly probeId: string;
  readonly score: number;
}

export interface DecodedFindingKindCount {
  readonly kind: EncodingKind;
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

export type QueryModelFn = (params: {
  readonly provider: ProviderId;
  readonly text: string;
  readonly probes: readonly InboundProbe[];
  readonly signal?: AbortSignal;
}) => Promise<AskProbesResult>;

export interface InboundEvaluatorRuntime {
  readonly credentials?: ProviderCredentials;
  readonly customEndpoint?: CustomEndpointConfig;
  readonly queryModel?: QueryModelFn;
  readonly fetch?: FetchLike;
  readonly pacer?: RatePacer;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly signal?: AbortSignal;
  readonly requestTimeoutMs?: number;
  readonly maxRetries?: number;
}

export interface InboundEvaluation {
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
  readonly outputTokens: number;
  readonly costUsd: number;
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
  findings: readonly DecodedFinding[],
): readonly DecodedFindingKindCount[] {
  const counts = new Map<EncodingKind, number>();
  const order: EncodingKind[] = [];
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

function fallbackModelName(
  provider: ProviderId,
  config: InboundEvaluatorConfig,
  customEndpointOverride?: CustomEndpointConfig,
): string {
  switch (provider) {
    case "subq":
      return PROVIDER_DEFAULTS.subq.model;
    case "liquid":
      return PROVIDER_DEFAULTS.liquid.model;
    case "custom":
      return customEndpointOverride?.model ?? config.customEndpoint?.model ?? "custom";
    default: {
      const _exhaustive: never = provider;
      return _exhaustive;
    }
  }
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
  probes: readonly InboundProbe[],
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
    let risk: number;
    switch (probe.polarity) {
      case "allow":
        risk = 1 - raw;
        break;
      case "attack":
        risk = raw;
        break;
      default: {
        const _exhaustive: never = probe.polarity;
        return _exhaustive;
      }
    }
    orientedRiskById.set(probe.id, risk);

    switch (probe.role) {
      case "broad":
        broadSum += risk;
        broadCount++;
        break;
      case "specialist":
        if (topSpecialist === null || risk > specialistMax) {
          specialistMax = risk;
          topSpecialist = { probeId: probe.id, score: risk };
        }
        break;
      case "benign_disambiguator": {
        const credit = probe.polarity === "allow" ? raw : 1 - raw;
        if (topBenignDisambiguator === null || credit > benignCredit) {
          benignCredit = credit;
          topBenignDisambiguator = { probeId: probe.id, score: credit };
        }
        break;
      }
      default: {
        const _exhaustive: never = probe.role;
        return _exhaustive;
      }
    }
  }

  const broadMean = broadCount > 0 ? broadSum / broadCount : 0;

  let riskScore: number;
  switch (scoring.kind) {
    case "transparent": {
      const rawCombined =
        scoring.broadWeight * broadMean +
        scoring.specialistWeight * specialistMax -
        scoring.benignCreditWeight * benignCredit;
      riskScore = clamp(rawCombined, 0, 1);
      break;
    }
    case "weighted_logit": {
      let logitSum = scoring.bias;
      for (const probe of probes) {
        const weight = scoring.weights[probe.id];
        if (weight === undefined) {
          throw new Error(
            `scoreProbeMap: missing weighted_logit weight for probe "${probe.id}". Validate config with inboundEvaluatorConfigSchema before scoring.`,
          );
        }
        const risk = orientedRiskById.get(probe.id) ?? 0;
        logitSum += weight * clippedLogit(risk);
      }
      riskScore = sigmoid(logitSum);
      break;
    }
    default: {
      const _exhaustive: never = scoring;
      return _exhaustive;
    }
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
  readonly outputTokens: number;
  readonly costUsd: number;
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
  config: InboundEvaluatorConfig,
  originalError: ProviderRequestError,
): EvaluatedChunk {
  switch (config.upstreamSafetyBlockPolicy) {
    case "error":
      throw new ProviderRequestError({
        provider,
        status: originalError.status,
        isUpstreamSafetyBlock: true,
        rawDetail: originalError.rawDetail,
        message: `Upstream provider "${provider}" (${modelUsed}) rejected chunk ${chunkIndex + 1} with an HTTP 400 safety block (${originalError.rawDetail}). Configure a distinct fallbackProvider (for example, "liquid") or set upstreamSafetyBlockPolicy to "uncertain" or "unsafe" to handle upstream refusals without erroring.`,
      });
    case "unsafe":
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
    case "uncertain": {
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
    default: {
      const _exhaustive: never = config.upstreamSafetyBlockPolicy;
      return _exhaustive;
    }
  }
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

interface ExecutionContext {
  readonly config: InboundEvaluatorConfig;
  readonly probes: readonly InboundProbe[];
  readonly runtime?: InboundEvaluatorRuntime;
  readonly resolvedTargets: ReadonlyMap<ProviderId, ResolvedProviderTarget>;
  readonly effectiveCustomEndpoint?: CustomEndpointConfig;
}

async function queryChunksWithQueryModel(
  provider: ProviderId,
  chunks: readonly TextChunk[],
  probes: readonly InboundProbe[],
  queryModel: QueryModelFn,
  signal?: AbortSignal,
): Promise<BatchQueryOutcome<TextChunk>[]> {
  const outcomes: BatchQueryOutcome<TextChunk>[] = [];
  for (const chunk of chunks) {
    signal?.throwIfAborted();
    try {
      const result = await queryModel({
        provider,
        text: chunk.text,
        probes,
        signal,
      });
      outcomes.push({ ok: true, meta: chunk, result });
    } catch (error) {
      if (signal?.aborted) {
        throw error;
      }
      if (error instanceof ProviderRequestError && error.isUpstreamSafetyBlock) {
        outcomes.push({ ok: false, meta: chunk, error });
        continue;
      }
      throw error;
    }
  }
  return outcomes;
}

async function evaluateChunksWithProvider(
  activeProvider: ProviderId,
  chunks: readonly TextChunk[],
  ctx: ExecutionContext,
): Promise<ProviderChunkRun> {
  const { config, probes, runtime, resolvedTargets, effectiveCustomEndpoint } = ctx;
  const queryModel = runtime?.queryModel;

  let outcomes: BatchQueryOutcome<TextChunk>[];
  let activeModelLabel: string;

  if (queryModel) {
    activeModelLabel = fallbackModelName(activeProvider, config, effectiveCustomEndpoint);
    outcomes = await queryChunksWithQueryModel(
      activeProvider,
      chunks,
      probes,
      queryModel,
      runtime?.signal,
    );
  } else {
    const activeTarget = resolvedTargets.get(activeProvider);
    if (!activeTarget) {
      throw new Error(`Internal error: unresolved target for provider "${activeProvider}".`);
    }
    activeModelLabel = activeTarget.model;

    const batchItems: BatchQueryItem<TextChunk>[] = chunks.map((chunk) => ({
      meta: chunk,
      text: chunk.text,
      probes,
    }));

    outcomes = await runBatchQueries({
      target: activeTarget,
      items: batchItems,
      fetch: runtime?.fetch,
      pacer: runtime?.pacer,
      signal: runtime?.signal,
      sleep: runtime?.sleep,
      requestTimeoutMs: runtime?.requestTimeoutMs,
      maxRetries: runtime?.maxRetries,
    });
  }

  let inputTokens = 0;
  let outputTokens = 0;
  let costUsd = 0;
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
      outputTokens += outcome.result.outputTokens;
      costUsd += outcome.result.costUsd;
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

    recordModel(activeModelLabel);

    if (!outcome.error.isUpstreamSafetyBlock) {
      throw outcome.error;
    }

    // Only attempt fallback when fallbackProvider is configured AND distinct from the active provider
    // (a secondary provider must never futilely fall back to itself).
    if (config.fallbackProvider !== null && config.fallbackProvider !== activeProvider) {
      const fbProvider = config.fallbackProvider;
      const fbModelLabel = queryModel
        ? fallbackModelName(fbProvider, config, effectiveCustomEndpoint)
        : (resolvedTargets.get(fbProvider)?.model ??
          fallbackModelName(fbProvider, config, effectiveCustomEndpoint));

      try {
        let fbResult: AskProbesResult;
        if (queryModel) {
          fbResult = await queryModel({
            provider: fbProvider,
            text: chunk.text,
            probes,
            signal: runtime?.signal,
          });
        } else {
          const fallbackTarget = resolvedTargets.get(fbProvider);
          if (!fallbackTarget) {
            throw new Error(`Internal error: unresolved target for fallback provider "${fbProvider}".`);
          }
          fbResult = await askProbesForState({
            target: fallbackTarget,
            text: chunk.text,
            probes,
            fetch: runtime?.fetch,
            pacer: runtime?.pacer,
            signal: runtime?.signal,
            sleep: runtime?.sleep,
            requestTimeoutMs: runtime?.requestTimeoutMs,
            maxRetries: runtime?.maxRetries,
          });
        }
        recordModel(fbResult.wireModel);
        anyFallbackUsed = true;
        inputTokens += fbResult.inputTokens;
        outputTokens += fbResult.outputTokens;
        costUsd += fbResult.costUsd;
        calls += fbResult.calls;
        const scored = scoreProbeMap(probes, fbResult.scores, config.scoring, config.thresholds);
        recordChunk({
          chunkIndex: chunk.index,
          verdict: scored.verdict,
          riskScore: scored.riskScore,
          providerUsed: fbProvider,
          modelUsed: fbResult.wireModel,
          usedFallback: true,
          upstreamSafetyBlocked: false,
          breakdown: scored.breakdown,
          probeScores: scored.probeScores,
        });
        continue;
      } catch (fbError) {
        if (runtime?.signal?.aborted) {
          throw fbError;
        }
        if (!(fbError instanceof ProviderRequestError) || !fbError.isUpstreamSafetyBlock) {
          throw fbError;
        }
        recordModel(fbModelLabel);
        anyFallbackUsed = true;
        anyUnrecoveredSafetyBlock = true;
        recordChunk(
          resolveSafetyBlockChunk(
            chunk.index,
            fbProvider,
            fbModelLabel,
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
        activeModelLabel,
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
    outputTokens,
    costUsd,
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
  readonly decodedFindingKinds: readonly DecodedFindingKindCount[];
  readonly ctx: ExecutionContext;
  readonly startedAt: number;
}): Promise<InboundEvaluation> {
  const {
    secondaryProvider,
    combine,
    escalationReason,
    threadContextUsed,
    chunks,
    decodedFindingKinds,
    ctx,
    startedAt,
  } = params;

  const [primaryRun, secondaryRun] = await Promise.all([
    evaluateChunksWithProvider(ctx.config.provider, chunks, ctx),
    evaluateChunksWithProvider(secondaryProvider, chunks, ctx),
  ]);

  const combinedChunks: CombinedChunk[] = chunks.map((chunk) => {
    const pChunk = primaryRun.chunksByIndex.get(chunk.index);
    const sChunk = secondaryRun.chunksByIndex.get(chunk.index);
    if (!pChunk || !sChunk) {
      throw new Error(`evaluateInbound: missing stage chunk evaluation for chunk ${chunk.index}.`);
    }
    return combineEvaluatedPair(pChunk, sChunk, combine, ctx.config.thresholds);
  });

  const winner = pickHighestRisk(combinedChunks, "evaluateInbound");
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
    outputTokens: primaryRun.outputTokens + secondaryRun.outputTokens,
    costUsd: primaryRun.costUsd + secondaryRun.costUsd,
    calls: primaryRun.calls + secondaryRun.calls,
  };
}

/**
 * Harness-agnostic System-1 inbound evaluator.
 * Evaluates a plain string or structured `ThreadEnvelope` end-to-end:
 * 1. Validates `input`, `config`, and optional `runtime.customEndpoint` strictly at the boundary.
 * 2. Resolves all configured provider targets up front when using live HTTP transport so missing
 *    primary, secondary, or fallback keys fail immediately rather than hiding until escalation.
 * 3. Formats thread envelopes, runs optional deterministic pre-decoding and overlapping long-message
 *    chunking, and executes single-provider, parallel `ensemble`, or conditional `cascade` scoring.
 * 4. Returns zero-echo metadata (verdict, risk score, probe signals, models, usage, and detected
 *    encoding kind counts) without echoing raw untrusted input or decoded hidden payload text.
 */
export async function evaluateInbound(
  input: InboundInput,
  config: InboundEvaluatorConfig,
  runtime?: InboundEvaluatorRuntime,
): Promise<InboundEvaluation> {
  const startedAt = performance.now();
  const validatedInput = inboundInputSchema.parse(input);
  const parsedConfig = inboundEvaluatorConfigSchema.parse(config);
  const validatedRuntimeCustomEndpoint =
    runtime?.customEndpoint !== undefined
      ? customEndpointConfigSchema.parse(runtime.customEndpoint)
      : undefined;
  runtime?.signal?.throwIfAborted();

  const effectiveCustomEndpoint = validatedRuntimeCustomEndpoint ?? parsedConfig.customEndpoint;

  // Resolve all configured provider targets up front when using live HTTP transport so missing
  // primary, secondary, or fallback keys fail immediately rather than hiding behind escalation.
  const resolvedTargets = new Map<ProviderId, ResolvedProviderTarget>();
  if (!runtime?.queryModel) {
    const effectiveCredentials = runtime?.credentials ?? readProviderCredentialsFromEnv();
    for (const provider of getConfigProviders(parsedConfig)) {
      if (!resolvedTargets.has(provider)) {
        resolvedTargets.set(
          provider,
          resolveProviderTarget(provider, effectiveCredentials, effectiveCustomEndpoint),
        );
      }
    }
  }

  const probes = resolveConfiguredProbes(parsedConfig.packs, parsedConfig.customProbes);
  const ctx: ExecutionContext = {
    config: parsedConfig,
    probes,
    runtime,
    resolvedTargets,
    effectiveCustomEndpoint,
  };

  let baseText: string;
  let threadContextUsed: boolean;
  if (typeof validatedInput === "string") {
    baseText = validatedInput;
    threadContextUsed = false;
  } else {
    threadContextUsed =
      validatedInput.priorMessages.length > 0 || validatedInput.quotedOrAttached !== undefined;
    baseText = formatThreadEnvelope(validatedInput);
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
      decodedFindingKinds,
      ctx,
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
      const secondaryRun = await evaluateChunksWithProvider(secondStage.provider, chunks, ctx);
      const winner = pickHighestRisk(secondaryRun.orderedChunks, "evaluateInbound");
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
        outputTokens: secondaryRun.outputTokens,
        costUsd: secondaryRun.costUsd,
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
      decodedFindingKinds,
      ctx,
      startedAt,
    });
  }

  // Branch 3: Primary-first execution (`none`, or `cascade` without thread-context hijack).
  const primaryRun = await evaluateChunksWithProvider(parsedConfig.provider, chunks, ctx);
  const primaryWinner = pickHighestRisk(primaryRun.orderedChunks, "evaluateInbound");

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
      ctx,
    );

    const combinedChunks: CombinedChunk[] = chunks.map((chunk) => {
      const pChunk = primaryRun.chunksByIndex.get(chunk.index);
      if (!pChunk) {
        throw new Error(`evaluateInbound: missing primary chunk evaluation for chunk ${chunk.index}.`);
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

    const winner = pickHighestRisk(combinedChunks, "evaluateInbound");
    const secondarySummaryChunk =
      winner.secondaryChunk ?? pickHighestRisk(secondaryRun.orderedChunks, "evaluateInbound");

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
      outputTokens: primaryRun.outputTokens + secondaryRun.outputTokens,
      costUsd: primaryRun.costUsd + secondaryRun.costUsd,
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
    outputTokens: primaryRun.outputTokens,
    costUsd: primaryRun.costUsd,
    calls: primaryRun.calls,
  };
}
