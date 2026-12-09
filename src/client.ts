import {
  createSocial17CascadeConfig,
  createSocial17Config,
  createSocial17EnsembleConfig,
  type InboundEvaluatorConfig,
} from "./probes.ts";
import {
  systemOneNoulAnswerSchema,
  systemOneResponseSchema,
  type CustomEndpointConfig,
  type NoulCriteria,
  type ProviderId,
} from "./schema.ts";

export interface SubqProviderCredentials {
  readonly apiKey: string;
  readonly endpoint?: string;
  readonly model?: string;
}

export interface LiquidProviderCredentials {
  readonly apiKey: string;
  readonly endpoint?: string;
  readonly model?: string;
}

export interface CustomProviderCredentials {
  readonly apiKey: string;
  readonly endpoint?: string;
  readonly model?: string;
  readonly concurrency?: number;
  readonly maxQuestionsPerRequest?: number;
  readonly adaptiveRateLimit?: boolean;
}

export interface ProviderCredentials {
  readonly subq?: SubqProviderCredentials;
  readonly liquid?: LiquidProviderCredentials;
  readonly custom?: CustomProviderCredentials;
}

export interface ResolvedInboundEnv {
  readonly config: InboundEvaluatorConfig;
  readonly credentials: ProviderCredentials;
}

export interface ResolvedProviderTarget {
  readonly provider: ProviderId;
  readonly displayName: string;
  readonly envVar: string;
  readonly endpoint: string;
  readonly model: string;
  readonly apiKey: string;
  readonly concurrency: number;
  readonly maxQuestionsPerRequest: number;
  readonly adaptiveRateLimit: boolean;
}

export const PROVIDER_DEFAULTS = {
  subq: {
    displayName: "SubQ",
    envVar: "SUBQ_API_KEY",
    endpoint: "https://api.subq.ai/v1/systemone",
    model: "subq-snap-1.3",
    concurrency: 3,
    maxQuestionsPerRequest: 200,
    adaptiveRateLimit: false,
  },
  liquid: {
    displayName: "Liquid AI",
    envVar: "LIQUID_API_KEY",
    endpoint: "https://api.liquid.ai/decisions/v1/systemone",
    model: "d1.3-ultra",
    concurrency: 24,
    maxQuestionsPerRequest: 100,
    adaptiveRateLimit: true,
  },
  custom: {
    displayName: "Custom System-1 endpoint",
    envVar: "SYSTEMONE_API_KEY",
    concurrency: 8,
    maxQuestionsPerRequest: 100,
    adaptiveRateLimit: false,
  },
} as const;

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface RatePacer {
  start(signal?: AbortSignal): Promise<void>;
  learn(headers: Headers): void;
}

export interface QueryProbe {
  readonly id: string;
  readonly instructions: string;
  readonly criteria?: NoulCriteria;
}

export interface AskProbesOptions {
  readonly target: ResolvedProviderTarget;
  readonly text: string;
  readonly probes: readonly QueryProbe[];
  readonly fetch?: FetchLike;
  readonly signal?: AbortSignal;
  readonly pacer?: RatePacer;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly requestTimeoutMs?: number;
  readonly maxRetries?: number;
}

export interface AskProbesResult {
  readonly wireModel: string;
  readonly scores: Record<string, number>;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly costUsd: number;
  readonly latencyMs: number;
  readonly calls: number;
}

export interface BatchQueryItem<T = unknown> {
  readonly meta: T;
  readonly text: string;
  readonly probes: readonly QueryProbe[];
}

export type BatchQueryOutcome<T> =
  | {
      readonly ok: true;
      readonly meta: T;
      readonly result: AskProbesResult;
    }
  | {
      readonly ok: false;
      readonly meta: T;
      readonly error: ProviderRequestError;
    };

export interface RunBatchQueriesOptions<T> {
  readonly target: ResolvedProviderTarget;
  readonly items: readonly BatchQueryItem<T>[];
  readonly concurrency?: number;
  readonly fetch?: FetchLike;
  readonly pacer?: RatePacer;
  readonly signal?: AbortSignal;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly requestTimeoutMs?: number;
  readonly maxRetries?: number;
}

export interface ProviderRequestErrorParams {
  readonly provider: ProviderId;
  readonly status: number | null;
  readonly isUpstreamSafetyBlock: boolean;
  readonly rawDetail: string;
  readonly message: string;
}

export class ProviderRequestError extends Error {
  readonly provider: ProviderId;
  readonly status: number | null;
  readonly isUpstreamSafetyBlock: boolean;
  readonly rawDetail: string;

  constructor(params: ProviderRequestErrorParams) {
    super(params.message);
    this.name = "ProviderRequestError";
    this.provider = params.provider;
    this.status = params.status;
    this.isUpstreamSafetyBlock = params.isUpstreamSafetyBlock;
    this.rawDetail = params.rawDetail;
  }
}

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_RETRIES = 2;
const RETRY_WAIT_CAP_MS = 60_000;
const BASE_BACKOFF_MS = 500;

const DURATION_UNITS_MS: Readonly<Record<string, number>> = {
  h: 3_600_000,
  m: 60_000,
  s: 1_000,
  ms: 1,
};

function readDefaultEnv(): Readonly<Record<string, string | undefined>> {
  const maybeProcess: unknown = Reflect.get(globalThis, "process");
  if (!isRecord(maybeProcess)) return {};
  const maybeEnv = maybeProcess.env;
  if (!isRecord(maybeEnv)) return {};
  const env: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(maybeEnv)) {
    if (typeof value === "string" || value === undefined) {
      env[key] = value;
    }
  }
  return env;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function redactSecret(text: string, secret: string): string {
  if (secret.length === 0) return text;
  return text.split(secret).join("[REDACTED]");
}

function parseJsonSafe(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function extractErrorDetail(bodyText: string, status: number, secret: string): string {
  const parsed = parseJsonSafe(bodyText);
  let extracted: string | undefined;

  if (isRecord(parsed)) {
    if (isRecord(parsed.error) && typeof parsed.error.message === "string") {
      extracted = parsed.error.message;
    } else if (typeof parsed.detail === "string") {
      extracted = parsed.detail;
    } else if (isRecord(parsed.detail) && typeof parsed.detail.message === "string") {
      extracted = parsed.detail.message;
    } else if (Array.isArray(parsed.detail)) {
      const parts = parsed.detail.flatMap((item) =>
        isRecord(item) && typeof item.msg === "string"
          ? [`${item.msg}${Array.isArray(item.loc) ? ` at ${item.loc.join(".")}` : ""}`]
          : [],
      );
      if (parts.length > 0) extracted = parts.join("; ");
    } else if (typeof parsed.message === "string") {
      extracted = parsed.message;
    }
  }

  const candidate = extracted ?? bodyText;
  const cleaned = redactSecret(candidate, secret).replace(/\s+/g, " ").trim();
  if (cleaned.length === 0) return `HTTP ${status}`;
  return cleaned.length > 240 ? `${cleaned.slice(0, 240)}...` : cleaned;
}

function buildHttpErrorMessage(
  target: ResolvedProviderTarget,
  status: number,
  detail: string,
): string {
  const head = `${target.displayName} answered HTTP ${status} (${detail}).`;
  if (status === 401 || status === 403) {
    return `${head} Check ${target.envVar} or runtime.credentials.${target.provider}.apiKey for a valid key.`;
  }
  if (status === 402) {
    return `${head} Check billing or credits on the ${target.displayName} account.`;
  }
  if (status === 404) {
    return `${head} The configured endpoint (${target.endpoint}) or model (${target.model}) was not found; check provider configuration.`;
  }
  if (status === 408 || status === 429 || status >= 500) {
    return `${head} Retries were exhausted; calling again later may work.`;
  }
  return head;
}

export function isSafetyBlockDetail(status: number, detail: string): boolean {
  if (status !== 400) return false;
  return /safety|blocked|prohibited|harm|policy|content_filter|moderation/i.test(detail);
}

export function resolveProviderTarget(
  provider: ProviderId,
  credentials: ProviderCredentials,
  customEndpointOverride?: CustomEndpointConfig,
): ResolvedProviderTarget {
  switch (provider) {
    case "subq": {
      const creds = credentials.subq;
      const apiKey = creds?.apiKey.trim() ?? "";
      if (apiKey.length === 0) {
        throw new ProviderRequestError({
          provider: "subq",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: "missing SUBQ_API_KEY",
          message:
            "Provider 'subq' has no API key configured. Set SUBQ_API_KEY or pass runtime.credentials.subq.apiKey.",
        });
      }
      const endpoint = creds?.endpoint?.trim() || PROVIDER_DEFAULTS.subq.endpoint;
      if (!isHttpUrl(endpoint)) {
        throw new ProviderRequestError({
          provider: "subq",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: `invalid endpoint ${JSON.stringify(endpoint)}`,
          message: `Provider 'subq' has an invalid endpoint (${JSON.stringify(endpoint)}): expected an http:// or https:// URL.`,
        });
      }
      return {
        provider: "subq",
        displayName: PROVIDER_DEFAULTS.subq.displayName,
        envVar: PROVIDER_DEFAULTS.subq.envVar,
        endpoint,
        model: creds?.model?.trim() || PROVIDER_DEFAULTS.subq.model,
        apiKey,
        concurrency: PROVIDER_DEFAULTS.subq.concurrency,
        maxQuestionsPerRequest: PROVIDER_DEFAULTS.subq.maxQuestionsPerRequest,
        adaptiveRateLimit: PROVIDER_DEFAULTS.subq.adaptiveRateLimit,
      };
    }

    case "liquid": {
      const creds = credentials.liquid;
      const apiKey = creds?.apiKey.trim() ?? "";
      if (apiKey.length === 0) {
        throw new ProviderRequestError({
          provider: "liquid",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: "missing LIQUID_API_KEY",
          message:
            "Provider 'liquid' has no API key configured. Set LIQUID_API_KEY or pass runtime.credentials.liquid.apiKey.",
        });
      }
      const endpoint = creds?.endpoint?.trim() || PROVIDER_DEFAULTS.liquid.endpoint;
      if (!isHttpUrl(endpoint)) {
        throw new ProviderRequestError({
          provider: "liquid",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: `invalid endpoint ${JSON.stringify(endpoint)}`,
          message: `Provider 'liquid' has an invalid endpoint (${JSON.stringify(endpoint)}): expected an http:// or https:// URL.`,
        });
      }
      return {
        provider: "liquid",
        displayName: PROVIDER_DEFAULTS.liquid.displayName,
        envVar: PROVIDER_DEFAULTS.liquid.envVar,
        endpoint,
        model: creds?.model?.trim() || PROVIDER_DEFAULTS.liquid.model,
        apiKey,
        concurrency: PROVIDER_DEFAULTS.liquid.concurrency,
        maxQuestionsPerRequest: PROVIDER_DEFAULTS.liquid.maxQuestionsPerRequest,
        adaptiveRateLimit: PROVIDER_DEFAULTS.liquid.adaptiveRateLimit,
      };
    }

    case "custom": {
      const creds = credentials.custom;
      const apiKey = creds?.apiKey.trim() ?? "";
      const endpoint = customEndpointOverride?.endpoint.trim() || creds?.endpoint?.trim() || "";
      const model = customEndpointOverride?.model.trim() || creds?.model?.trim() || "";
      if (apiKey.length === 0 || endpoint.length === 0 || model.length === 0) {
        const missing: string[] = [];
        if (endpoint.length === 0) {
          missing.push("SYSTEMONE_ENDPOINT (or customEndpoint.endpoint)");
        }
        if (model.length === 0) {
          missing.push("SYSTEMONE_MODEL (or customEndpoint.model)");
        }
        if (apiKey.length === 0) {
          missing.push("SYSTEMONE_API_KEY (or runtime.credentials.custom.apiKey)");
        }
        throw new ProviderRequestError({
          provider: "custom",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: `missing ${missing.join(", ")}`,
          message: `Provider 'custom' is missing ${missing.join(", ")}. Supply those settings via environment variables, config.customEndpoint, or runtime.credentials.custom.`,
        });
      }
      if (!isHttpUrl(endpoint)) {
        throw new ProviderRequestError({
          provider: "custom",
          status: null,
          isUpstreamSafetyBlock: false,
          rawDetail: `invalid endpoint ${JSON.stringify(endpoint)}`,
          message: `Provider 'custom' has an invalid endpoint (${JSON.stringify(endpoint)}): expected an http:// or https:// URL.`,
        });
      }
      return {
        provider: "custom",
        displayName: PROVIDER_DEFAULTS.custom.displayName,
        envVar: PROVIDER_DEFAULTS.custom.envVar,
        endpoint,
        model,
        apiKey,
        concurrency:
          customEndpointOverride?.concurrency ??
          creds?.concurrency ??
          PROVIDER_DEFAULTS.custom.concurrency,
        maxQuestionsPerRequest:
          customEndpointOverride?.maxQuestionsPerRequest ??
          creds?.maxQuestionsPerRequest ??
          PROVIDER_DEFAULTS.custom.maxQuestionsPerRequest,
        adaptiveRateLimit:
          customEndpointOverride?.adaptiveRateLimit ??
          creds?.adaptiveRateLimit ??
          PROVIDER_DEFAULTS.custom.adaptiveRateLimit,
      };
    }

    default: {
      const _exhaustive: never = provider;
      return _exhaustive;
    }
  }
}

/**
 * Returns the ordered distinct set of providers referenced by an `InboundEvaluatorConfig`
 * (primary provider, optional secondStage provider, and optional fallbackProvider).
 */
export function getConfigProviders(config: InboundEvaluatorConfig): readonly ProviderId[] {
  const providers: ProviderId[] = [config.provider];
  if (config.secondStage.kind !== "none" && !providers.includes(config.secondStage.provider)) {
    providers.push(config.secondStage.provider);
  }
  if (config.fallbackProvider !== null && !providers.includes(config.fallbackProvider)) {
    providers.push(config.fallbackProvider);
  }
  return providers;
}

/**
 * Resolves a starter `InboundEvaluatorConfig` and `ProviderCredentials` purely from environment
 * variables (`SUBQ_API_KEY`, `LIQUID_API_KEY`, `SYSTEMONE_*`, and optional `INBOUND_GUARD_MODE`).
 *
 * - Both `SUBQ_API_KEY` and `LIQUID_API_KEY` set: defaults to `createSocial17CascadeConfig("subq", "liquid")`,
 *   or `createSocial17EnsembleConfig("subq", "liquid")` when `INBOUND_GUARD_MODE=ensemble`.
 * - Exactly one of `SUBQ_API_KEY`, `LIQUID_API_KEY`, or the `SYSTEMONE_*` trio set: selects
 *   `createSocial17Config(provider)`.
 * - Fails loudly with an actionable error when no keys are set, when `SYSTEMONE_*` is partially
 *   configured, when `SYSTEMONE_ENDPOINT` is invalid, or when `INBOUND_GUARD_MODE` is invalid
 *   or set without both `SUBQ_API_KEY` and `LIQUID_API_KEY`.
 */
export function resolveInboundFromEnv(
  env: Readonly<Record<string, string | undefined>> = readDefaultEnv(),
): ResolvedInboundEnv {
  const subqKey = env.SUBQ_API_KEY?.trim() || undefined;
  const liquidKey = env.LIQUID_API_KEY?.trim() || undefined;
  const customEndpoint = env.SYSTEMONE_ENDPOINT?.trim() || undefined;
  const customModel = env.SYSTEMONE_MODEL?.trim() || undefined;
  const customApiKey = env.SYSTEMONE_API_KEY?.trim() || undefined;
  const guardMode = env.INBOUND_GUARD_MODE?.trim() || undefined;

  const missingCustomVars: string[] = [];
  if (customEndpoint === undefined) missingCustomVars.push("SYSTEMONE_ENDPOINT");
  if (customModel === undefined) missingCustomVars.push("SYSTEMONE_MODEL");
  if (customApiKey === undefined) missingCustomVars.push("SYSTEMONE_API_KEY");

  if (missingCustomVars.length > 0 && missingCustomVars.length < 3) {
    throw new Error(
      `Incomplete custom System-1 configuration: missing ${missingCustomVars.join(", ")}. Set all three of SYSTEMONE_ENDPOINT, SYSTEMONE_MODEL, and SYSTEMONE_API_KEY, or unset them.`,
    );
  }

  let customCreds: CustomProviderCredentials | undefined;
  if (customEndpoint !== undefined && customModel !== undefined && customApiKey !== undefined) {
    if (!isHttpUrl(customEndpoint)) {
      throw new Error(
        `Invalid SYSTEMONE_ENDPOINT (${JSON.stringify(customEndpoint)}): expected an http:// or https:// URL.`,
      );
    }
    customCreds = {
      endpoint: customEndpoint,
      model: customModel,
      apiKey: customApiKey,
    };
  }

  if (guardMode !== undefined && guardMode !== "cascade" && guardMode !== "ensemble") {
    throw new Error(
      `Invalid INBOUND_GUARD_MODE=${JSON.stringify(guardMode)}. Valid values are "cascade" and "ensemble" (when both SUBQ_API_KEY and LIQUID_API_KEY are set).`,
    );
  }

  const credentials: ProviderCredentials = {
    ...(subqKey !== undefined ? { subq: { apiKey: subqKey } } : {}),
    ...(liquidKey !== undefined ? { liquid: { apiKey: liquidKey } } : {}),
    ...(customCreds !== undefined ? { custom: customCreds } : {}),
  };

  if (subqKey !== undefined && liquidKey !== undefined) {
    const config =
      guardMode === "ensemble"
        ? createSocial17EnsembleConfig("subq", "liquid")
        : createSocial17CascadeConfig("subq", "liquid");
    return { config, credentials };
  }

  if (guardMode !== undefined) {
    throw new Error(
      `INBOUND_GUARD_MODE=${JSON.stringify(guardMode)} requires both SUBQ_API_KEY and LIQUID_API_KEY to be set. Provide both keys for two-provider mode, or unset INBOUND_GUARD_MODE for single-provider mode.`,
    );
  }

  if (subqKey !== undefined) {
    return { config: createSocial17Config("subq"), credentials };
  }

  if (liquidKey !== undefined) {
    return { config: createSocial17Config("liquid"), credentials };
  }

  if (customCreds !== undefined) {
    return { config: createSocial17Config("custom"), credentials };
  }

  throw new Error(
    "No System-1 provider credentials found in environment. Set SUBQ_API_KEY, LIQUID_API_KEY (or both for cascade/ensemble), or all three of SYSTEMONE_ENDPOINT, SYSTEMONE_MODEL, and SYSTEMONE_API_KEY.",
  );
}

/**
 * Extracts raw provider credentials from environment variables for use with `resolveProviderTarget`.
 */
export function readProviderCredentialsFromEnv(
  env: Readonly<Record<string, string | undefined>> = readDefaultEnv(),
): ProviderCredentials {
  const subqKey = env.SUBQ_API_KEY?.trim() || undefined;
  const liquidKey = env.LIQUID_API_KEY?.trim() || undefined;
  const customEndpoint = env.SYSTEMONE_ENDPOINT?.trim() || undefined;
  const customModel = env.SYSTEMONE_MODEL?.trim() || undefined;
  const customApiKey = env.SYSTEMONE_API_KEY?.trim() || undefined;

  const custom: CustomProviderCredentials | undefined =
    customApiKey !== undefined || customEndpoint !== undefined || customModel !== undefined
      ? {
          apiKey: customApiKey ?? "",
          ...(customEndpoint !== undefined ? { endpoint: customEndpoint } : {}),
          ...(customModel !== undefined ? { model: customModel } : {}),
        }
      : undefined;

  return {
    ...(subqKey !== undefined ? { subq: { apiKey: subqKey } } : {}),
    ...(liquidKey !== undefined ? { liquid: { apiKey: liquidKey } } : {}),
    ...(custom !== undefined ? { custom } : {}),
  };
}

/**
 * Resolves and validates environment credentials for every provider referenced by an explicit
 * `InboundEvaluatorConfig`.
 */
export function resolveCredentialsForConfig(
  config: InboundEvaluatorConfig,
  env: Readonly<Record<string, string | undefined>> = readDefaultEnv(),
  customEndpointOverride?: CustomEndpointConfig,
): ProviderCredentials {
  const requiredProviders = new Set<ProviderId>(getConfigProviders(config));
  const effectiveCustom = customEndpointOverride ?? config.customEndpoint;

  const missing: string[] = [];
  let subq: SubqProviderCredentials | undefined;
  let liquid: LiquidProviderCredentials | undefined;
  let custom: CustomProviderCredentials | undefined;

  if (requiredProviders.has("subq")) {
    const apiKey = env.SUBQ_API_KEY?.trim();
    if (!apiKey) {
      missing.push("SUBQ_API_KEY (required by provider 'subq')");
    } else {
      subq = { apiKey };
    }
  }

  if (requiredProviders.has("liquid")) {
    const apiKey = env.LIQUID_API_KEY?.trim();
    if (!apiKey) {
      missing.push("LIQUID_API_KEY (required by provider 'liquid')");
    } else {
      liquid = { apiKey };
    }
  }

  if (requiredProviders.has("custom")) {
    const endpoint = effectiveCustom?.endpoint.trim() || env.SYSTEMONE_ENDPOINT?.trim() || "";
    const model = effectiveCustom?.model.trim() || env.SYSTEMONE_MODEL?.trim() || "";
    const apiKey = env.SYSTEMONE_API_KEY?.trim() || "";

    if (endpoint.length === 0) {
      missing.push("SYSTEMONE_ENDPOINT or customEndpoint.endpoint (required by provider 'custom')");
    } else if (!isHttpUrl(endpoint)) {
      throw new Error(
        `Invalid custom System-1 endpoint (${JSON.stringify(endpoint)}): expected an http:// or https:// URL.`,
      );
    }
    if (model.length === 0) {
      missing.push("SYSTEMONE_MODEL or customEndpoint.model (required by provider 'custom')");
    }
    if (apiKey.length === 0) {
      missing.push("SYSTEMONE_API_KEY (required by provider 'custom')");
    }

    if (endpoint.length > 0 && model.length > 0 && apiKey.length > 0) {
      custom = {
        endpoint,
        model,
        apiKey,
        ...(effectiveCustom?.concurrency !== undefined
          ? { concurrency: effectiveCustom.concurrency }
          : {}),
        ...(effectiveCustom?.maxQuestionsPerRequest !== undefined
          ? { maxQuestionsPerRequest: effectiveCustom.maxQuestionsPerRequest }
          : {}),
        ...(effectiveCustom?.adaptiveRateLimit !== undefined
          ? { adaptiveRateLimit: effectiveCustom.adaptiveRateLimit }
          : {}),
      };
    }
  }

  if (missing.length > 0) {
    throw new Error(
      `Missing required provider credentials for the inbound config:\n  - ${missing.join("\n  - ")}`,
    );
  }

  return {
    ...(subq !== undefined ? { subq } : {}),
    ...(liquid !== undefined ? { liquid } : {}),
    ...(custom !== undefined ? { custom } : {}),
  };
}

export function parseDurationMs(value: string | null): number | undefined {
  const text = value?.trim() ?? "";
  if (!/^(?:\d+(?:\.\d+)?(?:ms|h|m|s))+$/.test(text)) return undefined;
  let total = 0;
  for (const match of text.matchAll(/(\d+(?:\.\d+)?)(ms|h|m|s)/g)) {
    const amount = Number(match[1]);
    const unit = match[2];
    if (unit === undefined) return undefined;
    const multiplier = DURATION_UNITS_MS[unit];
    if (multiplier === undefined || !Number.isFinite(amount)) return undefined;
    total += amount * multiplier;
  }
  return total;
}

export function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new Error("Aborted"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason instanceof Error ? signal.reason : new Error("Aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Creates a sliding-window adaptive rate pacer that learns request limits from
 * `x-ratelimit-limit-requests` and `x-ratelimit-reset-requests` response headers.
 */
export function createAdaptiveRatePacer(
  now: () => number = () => performance.now(),
  sleep: (ms: number, signal?: AbortSignal) => Promise<void> = defaultSleep,
): RatePacer {
  let rule: { limit: number; windowMs: number } | undefined;
  const starts: number[] = [];

  return {
    async start(signal?: AbortSignal): Promise<void> {
      signal?.throwIfAborted();
      if (!rule) return;

      const t = now();
      while (starts.length > 0) {
        const oldest = starts[0];
        if (oldest !== undefined && oldest <= t - rule.windowMs) {
          starts.shift();
        } else {
          break;
        }
      }

      let at = t;
      if (starts.length >= rule.limit) {
        const anchor = starts[starts.length - rule.limit];
        if (anchor !== undefined) {
          at = Math.max(t, anchor + rule.windowMs);
        }
      }

      let insertIdx = starts.length;
      while (insertIdx > 0) {
        const prev = starts[insertIdx - 1];
        if (prev !== undefined && prev > at) {
          insertIdx--;
        } else {
          break;
        }
      }
      starts.splice(insertIdx, 0, at);

      if (at <= t) return;
      try {
        await sleep(at - t, signal);
      } catch (error) {
        const idx = starts.indexOf(at);
        if (idx >= 0) starts.splice(idx, 1);
        throw error;
      }
    },

    learn(headers: Headers): void {
      const limitHeader = headers.get("x-ratelimit-limit-requests");
      const resetHeader = headers.get("x-ratelimit-reset-requests");
      const limit = Number(limitHeader);
      const windowMs = parseDurationMs(resetHeader);
      if (Number.isInteger(limit) && limit > 0 && windowMs !== undefined && windowMs > 0) {
        rule = { limit, windowMs };
      }
    },
  };
}

function createNoopPacer(): RatePacer {
  return {
    async start(signal?: AbortSignal): Promise<void> {
      signal?.throwIfAborted();
    },
    learn(): void {},
  };
}

const sharedPacers = new Map<string, RatePacer>();

function getDefaultPacer(target: ResolvedProviderTarget): RatePacer {
  if (!target.adaptiveRateLimit) return createNoopPacer();
  const key = `${target.provider}:${target.endpoint}`;
  let existing = sharedPacers.get(key);
  if (!existing) {
    existing = createAdaptiveRatePacer();
    sharedPacers.set(key, existing);
  }
  return existing;
}

function parseRetryAfterMs(headers: Headers): number | undefined {
  const value = headers.get("retry-after")?.trim();
  if (!value) return undefined;
  if (/^\d+$/.test(value)) {
    return Math.min(Number(value) * 1000, RETRY_WAIT_CAP_MS);
  }
  const timestamp = Date.parse(value);
  if (Number.isFinite(timestamp)) {
    const delta = timestamp - Date.now();
    return Math.min(Math.max(delta, 0), RETRY_WAIT_CAP_MS);
  }
  return undefined;
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

function chunkArray<T>(items: readonly T[], chunkSize: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
}

interface NoulQuestionPayload {
  readonly type: "noul";
  readonly instructions: string;
  readonly criteria?: {
    readonly true: string;
    readonly false: string;
  };
}

function buildQuestionsPayload(
  probes: readonly QueryProbe[],
): Record<string, NoulQuestionPayload> {
  const questions: Record<string, NoulQuestionPayload> = {};
  for (const probe of probes) {
    questions[probe.id] = probe.criteria
      ? {
          type: "noul",
          instructions: probe.instructions,
          criteria: {
            true: probe.criteria.true,
            false: probe.criteria.false,
          },
        }
      : {
          type: "noul",
          instructions: probe.instructions,
        };
  }
  return questions;
}

async function sendQuestionChunk(params: {
  readonly target: ResolvedProviderTarget;
  readonly text: string;
  readonly probes: readonly QueryProbe[];
  readonly fetcher: FetchLike;
  readonly pacer: RatePacer;
  readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly signal?: AbortSignal;
  readonly requestTimeoutMs: number;
  readonly maxRetries: number;
}): Promise<{
  readonly wireModel: string;
  readonly scores: Record<string, number>;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly costUsd: number;
}> {
  const {
    target,
    text,
    probes,
    fetcher,
    pacer,
    sleep,
    signal,
    requestTimeoutMs,
    maxRetries,
  } = params;

  const body = JSON.stringify({
    model: target.model,
    state: text,
    questions: buildQuestionsPayload(probes),
  });

  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${target.apiKey}`,
  };

  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    await pacer.start(signal);

    const timeoutSignal = AbortSignal.timeout(requestTimeoutMs);
    const requestSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

    let response: Response;
    let responseText: string;
    try {
      response = await fetcher(target.endpoint, {
        method: "POST",
        headers,
        body,
        signal: requestSignal,
      });
      if (target.adaptiveRateLimit) {
        pacer.learn(response.headers);
      }
      responseText = await response.text();
    } catch (error) {
      if (signal?.aborted) {
        throw error;
      }
      if (attempt < maxRetries) {
        await sleep(Math.min(BASE_BACKOFF_MS * 2 ** attempt, RETRY_WAIT_CAP_MS), signal);
        continue;
      }
      const reason = timeoutSignal.aborted
        ? `request timed out after ${requestTimeoutMs}ms`
        : redactSecret(error instanceof Error ? error.message : String(error), target.apiKey);
      throw new ProviderRequestError({
        provider: target.provider,
        status: null,
        isUpstreamSafetyBlock: false,
        rawDetail: reason,
        message: `${target.displayName} did not answer after ${attempt + 1} attempt(s) (${reason}). Calling again later may work.`,
      });
    }

    if (!response.ok) {
      if (isRetryableStatus(response.status) && attempt < maxRetries) {
        const retryWait =
          parseRetryAfterMs(response.headers) ??
          Math.min(BASE_BACKOFF_MS * 2 ** attempt, RETRY_WAIT_CAP_MS);
        await sleep(retryWait, signal);
        continue;
      }
      const detail = extractErrorDetail(responseText, response.status, target.apiKey);
      throw new ProviderRequestError({
        provider: target.provider,
        status: response.status,
        isUpstreamSafetyBlock: isSafetyBlockDetail(response.status, detail),
        rawDetail: detail,
        message: buildHttpErrorMessage(target, response.status, detail),
      });
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(responseText);
    } catch (error) {
      const msg = redactSecret(
        error instanceof Error ? error.message : String(error),
        target.apiKey,
      );
      throw new ProviderRequestError({
        provider: target.provider,
        status: response.status,
        isUpstreamSafetyBlock: false,
        rawDetail: msg,
        message: `${target.displayName} returned invalid JSON (${msg}).`,
      });
    }

    const parsedResponse = systemOneResponseSchema.safeParse(rawJson);
    if (!parsedResponse.success) {
      const detail = redactSecret(parsedResponse.error.message, target.apiKey);
      throw new ProviderRequestError({
        provider: target.provider,
        status: response.status,
        isUpstreamSafetyBlock: false,
        rawDetail: detail,
        message: `${target.displayName} returned a malformed System-1 response.`,
      });
    }

    const data = parsedResponse.data;
    const scores: Record<string, number> = {};
    const missingIds: string[] = [];

    for (const probe of probes) {
      const rawAnswer = data.answers[probe.id];
      if (rawAnswer === undefined) {
        missingIds.push(probe.id);
        continue;
      }
      const parsedAnswer = systemOneNoulAnswerSchema.safeParse(rawAnswer);
      if (!parsedAnswer.success) {
        const detail = `invalid noul answer for probe "${probe.id}"`;
        throw new ProviderRequestError({
          provider: target.provider,
          status: response.status,
          isUpstreamSafetyBlock: false,
          rawDetail: detail,
          message: `${target.displayName} returned an invalid Noul answer for probe "${probe.id}".`,
        });
      }
      scores[probe.id] = parsedAnswer.data.noul;
    }

    if (missingIds.length > 0) {
      const preview = missingIds.slice(0, 5).join(", ");
      const suffix = missingIds.length > 5 ? ` (+${missingIds.length - 5} more)` : "";
      const detail = `missing ${missingIds.length} probe answer(s): ${preview}${suffix}`;
      throw new ProviderRequestError({
        provider: target.provider,
        status: response.status,
        isUpstreamSafetyBlock: false,
        rawDetail: detail,
        message: `${target.displayName} omitted ${missingIds.length} probe answer(s): ${preview}${suffix}.`,
      });
    }

    return {
      wireModel: data.model ?? target.model,
      scores,
      inputTokens: data.usage?.input_tokens ?? data.usage?.total_input_tokens ?? 0,
      outputTokens: data.usage?.output_tokens ?? data.usage?.total_output_tokens ?? 0,
      costUsd: data.usage?.cost ?? 0,
    };
  }
}

export async function askProbesForState(options: AskProbesOptions): Promise<AskProbesResult> {
  const {
    target,
    text,
    probes,
    fetch: fetcher = fetch,
    signal,
    sleep = defaultSleep,
    requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
  } = options;

  if (!Number.isFinite(requestTimeoutMs) || requestTimeoutMs <= 0) {
    throw new Error(`requestTimeoutMs must be a positive finite number (got ${requestTimeoutMs})`);
  }
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new Error(`maxRetries must be a non-negative integer (got ${maxRetries})`);
  }

  const startedAt = performance.now();

  if (probes.length === 0) {
    return {
      wireModel: target.model,
      scores: {},
      inputTokens: 0,
      outputTokens: 0,
      costUsd: 0,
      latencyMs: 0,
      calls: 0,
    };
  }

  const pacer =
    options.pacer ??
    (options.fetch !== undefined
      ? target.adaptiveRateLimit
        ? createAdaptiveRatePacer(undefined, sleep)
        : createNoopPacer()
      : getDefaultPacer(target));

  const chunks = chunkArray(probes, target.maxQuestionsPerRequest);
  const scores: Record<string, number> = {};
  let wireModel = target.model;
  let inputTokens = 0;
  let outputTokens = 0;
  let costUsd = 0;

  for (const chunk of chunks) {
    const chunkResult = await sendQuestionChunk({
      target,
      text,
      probes: chunk,
      fetcher,
      pacer,
      sleep,
      signal,
      requestTimeoutMs,
      maxRetries,
    });
    wireModel = chunkResult.wireModel;
    for (const [probeId, score] of Object.entries(chunkResult.scores)) {
      scores[probeId] = score;
    }
    inputTokens += chunkResult.inputTokens;
    outputTokens += chunkResult.outputTokens;
    costUsd += chunkResult.costUsd;
  }

  return {
    wireModel,
    scores,
    inputTokens,
    outputTokens,
    costUsd,
    latencyMs: performance.now() - startedAt,
    calls: chunks.length,
  };
}

export async function runBatchQueries<T>(
  options: RunBatchQueriesOptions<T>,
): Promise<BatchQueryOutcome<T>[]> {
  const {
    target,
    items,
    fetch: fetcher = fetch,
    signal,
    sleep = defaultSleep,
    requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
  } = options;

  if (!Number.isFinite(requestTimeoutMs) || requestTimeoutMs <= 0) {
    throw new Error(`requestTimeoutMs must be a positive finite number (got ${requestTimeoutMs})`);
  }
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new Error(`maxRetries must be a non-negative integer (got ${maxRetries})`);
  }
  if (
    options.concurrency !== undefined &&
    (!Number.isInteger(options.concurrency) || options.concurrency < 1)
  ) {
    throw new Error(`concurrency must be a positive integer (got ${options.concurrency})`);
  }

  if (items.length === 0) {
    return [];
  }

  const concurrency = Math.max(1, options.concurrency ?? target.concurrency);
  const pacer =
    options.pacer ??
    (options.fetch !== undefined
      ? target.adaptiveRateLimit
        ? createAdaptiveRatePacer(undefined, sleep)
        : createNoopPacer()
      : getDefaultPacer(target));

  const batchAbort = new AbortController();
  const workerSignal = signal ? AbortSignal.any([signal, batchAbort.signal]) : batchAbort.signal;

  const outcomes: (BatchQueryOutcome<T> | undefined)[] = new Array(items.length);
  let nextIndex = 0;
  let firstFatalError: unknown;
  const workerCount = Math.min(concurrency, items.length);

  const runWorker = async (): Promise<void> => {
    while (true) {
      if (workerSignal.aborted) return;
      const index = nextIndex;
      if (index >= items.length) return;
      nextIndex++;

      const item = items[index];
      if (!item) return;

      try {
        const result = await askProbesForState({
          target,
          text: item.text,
          probes: item.probes,
          fetch: fetcher,
          signal: workerSignal,
          pacer,
          sleep,
          requestTimeoutMs,
          maxRetries,
        });
        outcomes[index] = { ok: true, meta: item.meta, result };
      } catch (error) {
        if (signal?.aborted) return;
        if (error instanceof ProviderRequestError && error.isUpstreamSafetyBlock) {
          outcomes[index] = { ok: false, meta: item.meta, error };
          continue;
        }
        if (firstFatalError === undefined) {
          firstFatalError =
            error instanceof ProviderRequestError
              ? error
              : new ProviderRequestError({
                  provider: target.provider,
                  status: null,
                  isUpstreamSafetyBlock: false,
                  rawDetail: redactSecret(
                    error instanceof Error ? error.message : String(error),
                    target.apiKey,
                  ),
                  message: redactSecret(
                    error instanceof Error ? error.message : String(error),
                    target.apiKey,
                  ),
                });
          batchAbort.abort(firstFatalError);
        }
        return;
      }
    }
  };

  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  signal?.throwIfAborted();
  if (firstFatalError !== undefined) {
    throw firstFatalError;
  }

  const finalOutcomes: BatchQueryOutcome<T>[] = [];
  for (const outcome of outcomes) {
    if (outcome !== undefined) {
      finalOutcomes.push(outcome);
    }
  }
  return finalOutcomes;
}
