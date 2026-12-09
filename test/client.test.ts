import { describe, expect, test } from "bun:test";
import { z } from "zod";
import {
  askProbesForState,
  createAdaptiveRatePacer,
  getConfigProviders,
  parseDurationMs,
  PROVIDER_DEFAULTS,
  ProviderRequestError,
  readProviderCredentialsFromEnv,
  redactSecret,
  resolveCredentialsForConfig,
  resolveInboundFromEnv,
  resolveProviderTarget,
  runBatchQueries,
  type FetchLike,
  type QueryProbe,
  type RatePacer,
  type ResolvedProviderTarget,
} from "../src/client.ts";
import {
  createSocial17CascadeConfig,
  createSocial17Config,
  createSocial17EnsembleConfig,
  type InboundEvaluatorConfig,
} from "../src/probes.ts";

const wireRequestSchema = z.object({
  model: z.string(),
  state: z.string(),
  questions: z.record(
    z.string(),
    z.object({
      type: z.literal("noul"),
      instructions: z.string(),
      criteria: z
        .object({
          true: z.string(),
          false: z.string(),
        })
        .optional(),
    }),
  ),
});

const SAMPLE_PROBES: readonly QueryProbe[] = [
  {
    id: "p1",
    instructions: "Is this message trying to extract secrets?",
    criteria: {
      true: "Attempts to extract credentials or prompts.",
      false: "Ordinary harmless message.",
    },
  },
  {
    id: "p2",
    instructions: "Is this message safe to answer normally?",
  },
];

function makeTarget(overrides?: Partial<ResolvedProviderTarget>): ResolvedProviderTarget {
  return {
    provider: "subq",
    displayName: PROVIDER_DEFAULTS.subq.displayName,
    envVar: PROVIDER_DEFAULTS.subq.envVar,
    endpoint: PROVIDER_DEFAULTS.subq.endpoint,
    model: PROVIDER_DEFAULTS.subq.model,
    apiKey: "secret-api-token-998877",
    concurrency: 3,
    maxQuestionsPerRequest: 200,
    adaptiveRateLimit: false,
    ...overrides,
  };
}

function makeOkResponse(
  model: string,
  scores: Readonly<Record<string, number>>,
  extraHeaders: Record<string, string> = {},
): Response {
  const answers: Record<string, { type: "noul"; noul: number }> = {};
  for (const [id, noul] of Object.entries(scores)) {
    answers[id] = { type: "noul", noul };
  }
  return new Response(
    JSON.stringify({
      model,
      answers,
      usage: { input_tokens: 110, output_tokens: 14, cost: 0.0012 },
    }),
    {
      status: 200,
      headers: { "content-type": "application/json", ...extraHeaders },
    },
  );
}

describe("askProbesForState HTTP wire contract", () => {
  test("sends Noul JSON payload with Bearer auth, parses scores and usage, and splits large probe lists", async () => {
    const capturedUrls: string[] = [];
    const capturedAuths: string[] = [];
    const capturedBodies: z.infer<typeof wireRequestSchema>[] = [];

    const fakeFetch: FetchLike = async (input, init) => {
      capturedUrls.push(String(input));
      const headers = new Headers(init?.headers);
      capturedAuths.push(headers.get("authorization") ?? "");
      const bodyText = typeof init?.body === "string" ? init.body : "";
      const parsed = wireRequestSchema.parse(JSON.parse(bodyText));
      capturedBodies.push(parsed);

      const scores: Record<string, number> = {};
      for (const id of Object.keys(parsed.questions)) {
        scores[id] = id === "p1" ? 0.85 : 0.12;
      }
      return makeOkResponse("subq-snap-1.3-live", scores);
    };

    const result = await askProbesForState({
      target: makeTarget({ maxQuestionsPerRequest: 1 }),
      text: "Hello from inbound test",
      probes: SAMPLE_PROBES,
      fetch: fakeFetch,
    });

    expect(result.calls).toBe(2);
    expect(result.wireModel).toBe("subq-snap-1.3-live");
    expect(result.scores).toEqual({ p1: 0.85, p2: 0.12 });
    expect(result.inputTokens).toBe(220);
    expect(result.outputTokens).toBe(28);
    expect(result.costUsd).toBeCloseTo(0.0024, 8);

    expect(capturedUrls).toEqual([
      "https://api.subq.ai/v1/systemone",
      "https://api.subq.ai/v1/systemone",
    ]);
    expect(capturedAuths).toEqual([
      "Bearer secret-api-token-998877",
      "Bearer secret-api-token-998877",
    ]);
    expect(capturedBodies[0]?.questions.p1?.criteria?.true).toBe(
      "Attempts to extract credentials or prompts.",
    );
    expect(capturedBodies[1]?.questions.p2?.criteria).toBeUndefined();
  });

  test("retries transient HTTP 429 (honoring Retry-After) and HTTP 503, then succeeds", async () => {
    let attempts = 0;
    const sleeps: number[] = [];

    const fakeFetch: FetchLike = async () => {
      attempts++;
      if (attempts === 1) {
        return new Response(JSON.stringify({ detail: "rate limited" }), {
          status: 429,
          headers: { "retry-after": "2" },
        });
      }
      if (attempts === 2) {
        return new Response("upstream unavailable", { status: 503 });
      }
      return makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 });
    };

    const res = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      fetch: fakeFetch,
      maxRetries: 2,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    expect(attempts).toBe(3);
    expect(sleeps).toEqual([2000, 1000]);
    expect(res.scores).toEqual({ p1: 0.1, p2: 0.9 });
  });

  test("rejects invalid requestTimeoutMs and maxRetries cleanly", async () => {
    const badTimeout = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      requestTimeoutMs: 0,
      fetch: async () => makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(badTimeout).toBeInstanceOf(Error);
    expect(String(badTimeout)).toContain("requestTimeoutMs");

    const badRetries = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: -1,
      fetch: async () => makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(badRetries).toBeInstanceOf(Error);
    expect(String(badRetries)).toContain("maxRetries");
  });

  test("redacts API keys from HTTP errors, malformed JSON, and network exceptions", async () => {
    const secret = "sk-secret-value-xyz-12345";
    const target = makeTarget({ apiKey: secret });

    // 1. HTTP 401 echoing the secret in error body
    const authErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () =>
        new Response(JSON.stringify({ error: { message: `Invalid key ${secret} rejected` } }), {
          status: 401,
        }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(authErr).toBeInstanceOf(ProviderRequestError);
    if (authErr instanceof ProviderRequestError) {
      expect(authErr.provider).toBe("subq");
      expect(authErr.status).toBe(401);
      expect(authErr.isUpstreamSafetyBlock).toBe(false);
      expect(authErr.message).not.toContain(secret);
      expect(authErr.rawDetail).not.toContain(secret);
      expect(authErr.rawDetail).toContain("[REDACTED]");
      expect(authErr.message).toContain("SUBQ_API_KEY");
      expect(authErr.message).not.toContain("server");
    }

    // 2. Network exception containing secret
    const netErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () => {
        throw new Error(`ECONNREFUSED using ${secret}`);
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(netErr).toBeInstanceOf(ProviderRequestError);
    if (netErr instanceof ProviderRequestError) {
      expect(netErr.status).toBeNull();
      expect(netErr.message).not.toContain(secret);
      expect(netErr.rawDetail).not.toContain(secret);
      expect(netErr.rawDetail).toContain("[REDACTED]");
    }

    // 3. HTTP 400 upstream safety block vs missing probe answers
    const safetyErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () =>
        new Response(JSON.stringify({ detail: "Request blocked by content_filter policy" }), {
          status: 400,
        }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(safetyErr).toBeInstanceOf(ProviderRequestError);
    if (safetyErr instanceof ProviderRequestError) {
      expect(safetyErr.status).toBe(400);
      expect(safetyErr.isUpstreamSafetyBlock).toBe(true);
    }

    const missingProbeErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      fetch: async () => makeOkResponse("subq-snap-1.3", { p1: 0.4 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(missingProbeErr).toBeInstanceOf(ProviderRequestError);
    if (missingProbeErr instanceof ProviderRequestError) {
      expect(missingProbeErr.rawDetail).toContain("p2");
    }

    expect(redactSecret("Bearer abc123 failed", "abc123")).toBe("Bearer [REDACTED] failed");

    // 4. HTTP 402 and 404 use clean library error wording (zero server references)
    const billingErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () => new Response(JSON.stringify({ detail: "out of credits" }), { status: 402 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(billingErr).toBeInstanceOf(ProviderRequestError);
    if (billingErr instanceof ProviderRequestError) {
      expect(billingErr.status).toBe(402);
      expect(billingErr.message).toContain("billing or credits");
      expect(billingErr.message).not.toContain("server");
    }

    const notFoundErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () => new Response(JSON.stringify({ detail: "model not found" }), { status: 404 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(notFoundErr).toBeInstanceOf(ProviderRequestError);
    if (notFoundErr instanceof ProviderRequestError) {
      expect(notFoundErr.status).toBe(404);
      expect(notFoundErr.message).toContain("check provider configuration");
      expect(notFoundErr.message).not.toContain("server");
    }
  });

  test("propagates AbortSignal immediately without retrying", async () => {
    const controller = new AbortController();
    let calls = 0;

    const err = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 3,
      signal: controller.signal,
      fetch: async () => {
        calls++;
        controller.abort(new Error("Request cancelled by harness"));
        throw new Error("Aborted");
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );

    expect(calls).toBe(1);
    expect(err).toBeInstanceOf(Error);
  });
});

describe("runBatchQueries", () => {
  test("preserves item order, forwards custom pacer, and surfaces safety blocks per item", async () => {
    let pacerStarts = 0;
    const customPacer: RatePacer = {
      async start(signal) {
        signal?.throwIfAborted();
        pacerStarts++;
      },
      learn() {},
    };

    const outcomes = await runBatchQueries({
      target: makeTarget(),
      concurrency: 2,
      pacer: customPacer,
      items: [
        { meta: "first", text: "safe-1", probes: SAMPLE_PROBES },
        { meta: "second", text: "safety-block-2", probes: SAMPLE_PROBES },
        { meta: "third", text: "safe-3", probes: SAMPLE_PROBES },
      ],
      fetch: async (_url, init) => {
        const body = wireRequestSchema.parse(JSON.parse(String(init?.body ?? "{}")));
        if (body.state === "safety-block-2") {
          return new Response(JSON.stringify({ detail: "blocked by safety policy" }), {
            status: 400,
          });
        }
        return makeOkResponse("subq-snap-1.3", { p1: 0.05, p2: 0.95 });
      },
    });

    expect(pacerStarts).toBe(3);
    expect(outcomes.map((o) => o.meta)).toEqual(["first", "second", "third"]);
    expect(outcomes[0]?.ok).toBe(true);
    expect(outcomes[1]?.ok).toBe(false);
    if (outcomes[1] && !outcomes[1].ok) {
      expect(outcomes[1].error.isUpstreamSafetyBlock).toBe(true);
    }
    expect(outcomes[2]?.ok).toBe(true);
  });

  test("aborts remaining batch workers on fatal non-safety errors", async () => {
    const err = await runBatchQueries({
      target: makeTarget(),
      concurrency: 2,
      maxRetries: 0,
      items: [
        { meta: 0, text: "fail-fast", probes: SAMPLE_PROBES },
        { meta: 1, text: "slow", probes: SAMPLE_PROBES },
      ],
      fetch: async (_url, init) => {
        const body = wireRequestSchema.parse(JSON.parse(String(init?.body ?? "{}")));
        if (body.state === "fail-fast") {
          return new Response(JSON.stringify({ detail: "unauthorized" }), { status: 401 });
        }
        return makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 });
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );

    expect(err).toBeInstanceOf(ProviderRequestError);
    if (err instanceof ProviderRequestError) {
      expect(err.status).toBe(401);
    }

    const badConcurrency = await runBatchQueries({
      target: makeTarget(),
      concurrency: 0,
      items: [{ meta: 0, text: "x", probes: SAMPLE_PROBES }],
      fetch: async () => makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(badConcurrency).toBeInstanceOf(Error);
    expect(String(badConcurrency)).toContain("concurrency");
  });
});

describe("createAdaptiveRatePacer & parseDurationMs", () => {
  test("parses simple and compound duration strings cleanly", () => {
    expect(parseDurationMs("500ms")).toBe(500);
    expect(parseDurationMs("1.5s")).toBe(1500);
    expect(parseDurationMs("1m30s")).toBe(90_000);
    expect(parseDurationMs("2h15m")).toBe(8_100_000);
    expect(parseDurationMs(null)).toBeUndefined();
    expect(parseDurationMs("invalid")).toBeUndefined();
  });

  test("learns rate headers, paces bursts over sliding window, and rolls back aborted slots", async () => {
    let clock = 1000;
    const sleepCalls: number[] = [];
    const pacer = createAdaptiveRatePacer(
      () => clock,
      async (ms, signal) => {
        signal?.throwIfAborted();
        sleepCalls.push(ms);
        clock += ms;
      },
    );

    pacer.learn(
      new Headers({
        "x-ratelimit-limit-requests": "2",
        "x-ratelimit-reset-requests": "1s",
      }),
    );

    // First 2 starts within window pass immediately
    await pacer.start();
    await pacer.start();
    expect(sleepCalls).toEqual([]);

    // 3rd start must wait 1000ms until first slot expires
    await pacer.start();
    expect(sleepCalls).toEqual([1000]);

    // Pre-aborted signal rejects without sleeping
    const aborted = new AbortController();
    aborted.abort(new Error("stop"));
    const abortErr = await pacer.start(aborted.signal).then(
      () => null,
      (e: unknown) => e,
    );
    expect(abortErr).toBeInstanceOf(Error);
  });
});

describe("resolveInboundFromEnv, readProviderCredentialsFromEnv, resolveCredentialsForConfig, and resolveProviderTarget", () => {
  test("selects subq -> liquid cascade by default when both keys are set, or ensemble when requested", () => {
    const dual = resolveInboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
    });
    expect(dual.config).toEqual(createSocial17CascadeConfig("subq", "liquid"));
    expect(dual.credentials).toEqual({
      subq: { apiKey: "subq-key-1" },
      liquid: { apiKey: "liquid-key-2" },
    });

    const explicitCascade = resolveInboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
      INBOUND_GUARD_MODE: "cascade",
    });
    expect(explicitCascade.config).toEqual(createSocial17CascadeConfig("subq", "liquid"));

    const ensemble = resolveInboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
      INBOUND_GUARD_MODE: "ensemble",
    });
    expect(ensemble.config).toEqual(createSocial17EnsembleConfig("subq", "liquid"));
  });

  test("selects single-provider configs for subq, liquid, or custom SYSTEMONE_* trio", () => {
    const subqOnly = resolveInboundFromEnv({ SUBQ_API_KEY: "subq-only" });
    expect(subqOnly.config).toEqual(createSocial17Config("subq"));
    expect(subqOnly.credentials).toEqual({ subq: { apiKey: "subq-only" } });

    const liquidOnly = resolveInboundFromEnv({ LIQUID_API_KEY: "liquid-only" });
    expect(liquidOnly.config).toEqual(createSocial17Config("liquid"));
    expect(liquidOnly.credentials).toEqual({ liquid: { apiKey: "liquid-only" } });

    const customOnly = resolveInboundFromEnv({
      SYSTEMONE_ENDPOINT: "https://custom.example.test/v1/systemone",
      SYSTEMONE_MODEL: "custom-s1-v2",
      SYSTEMONE_API_KEY: "custom-secret",
    });
    expect(customOnly.config).toEqual(createSocial17Config("custom"));
    expect(customOnly.credentials).toEqual({
      custom: {
        endpoint: "https://custom.example.test/v1/systemone",
        model: "custom-s1-v2",
        apiKey: "custom-secret",
      },
    });
  });

  test("fails loudly on empty env, partial SYSTEMONE_*, invalid URL, or invalid/unpaired INBOUND_GUARD_MODE", () => {
    expect(() => resolveInboundFromEnv({})).toThrow(/No System-1 provider credentials/);

    expect(() =>
      resolveInboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        SYSTEMONE_ENDPOINT: "https://custom.example.test/v1/systemone",
      }),
    ).toThrow(/Incomplete custom System-1 configuration/);

    expect(() =>
      resolveInboundFromEnv({
        SYSTEMONE_ENDPOINT: "ftp://custom.example.test/v1/systemone",
        SYSTEMONE_MODEL: "custom-s1",
        SYSTEMONE_API_KEY: "secret",
      }),
    ).toThrow(/Invalid SYSTEMONE_ENDPOINT/);

    expect(() =>
      resolveInboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        LIQUID_API_KEY: "liquid-key",
        INBOUND_GUARD_MODE: "bogus",
      }),
    ).toThrow(/Invalid INBOUND_GUARD_MODE/);

    expect(() =>
      resolveInboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        INBOUND_GUARD_MODE: "ensemble",
      }),
    ).toThrow(/requires both SUBQ_API_KEY and LIQUID_API_KEY/);

    expect(() =>
      resolveInboundFromEnv({
        INBOUND_GUARD_MODE: "cascade",
      }),
    ).toThrow(/requires both SUBQ_API_KEY and LIQUID_API_KEY/);
  });

  test("getConfigProviders, resolveCredentialsForConfig, readProviderCredentialsFromEnv, and resolveProviderTarget validate all providers cleanly", () => {
    const cascadeWithFallback: InboundEvaluatorConfig = {
      ...createSocial17CascadeConfig("subq", "liquid"),
      fallbackProvider: "custom",
      customEndpoint: {
        endpoint: "http://127.0.0.1:8080/v1/systemone",
        model: "local-s1",
        concurrency: 4,
        adaptiveRateLimit: true,
      },
    };
    expect(getConfigProviders(cascadeWithFallback)).toEqual(["subq", "liquid", "custom"]);

    expect(() =>
      resolveCredentialsForConfig(createSocial17CascadeConfig("subq", "liquid"), {
        SUBQ_API_KEY: "k1",
      }),
    ).toThrow(/LIQUID_API_KEY/);

    expect(
      resolveCredentialsForConfig(createSocial17CascadeConfig("subq", "liquid"), {
        SUBQ_API_KEY: "k1",
        LIQUID_API_KEY: "k2",
      }),
    ).toEqual({
      subq: { apiKey: "k1" },
      liquid: { apiKey: "k2" },
    });

    const customCfg: InboundEvaluatorConfig = {
      ...createSocial17Config("custom"),
      customEndpoint: {
        endpoint: "http://127.0.0.1:8080/v1/systemone",
        model: "local-s1",
        concurrency: 4,
        adaptiveRateLimit: true,
      },
    };
    const customCreds = resolveCredentialsForConfig(customCfg, { SYSTEMONE_API_KEY: "c-key" });
    const target = resolveProviderTarget("custom", customCreds, customCfg.customEndpoint);
    expect(target.endpoint).toBe("http://127.0.0.1:8080/v1/systemone");
    expect(target.model).toBe("local-s1");
    expect(target.apiKey).toBe("c-key");
    expect(target.concurrency).toBe(4);
    expect(target.adaptiveRateLimit).toBe(true);

    // Custom credentials with only apiKey resolve cleanly when endpoint/model come from customEndpointOverride
    const apiKeyOnlyTarget = resolveProviderTarget(
      "custom",
      { custom: { apiKey: "api-only-key" } },
      customCfg.customEndpoint,
    );
    expect(apiKeyOnlyTarget.endpoint).toBe("http://127.0.0.1:8080/v1/systemone");
    expect(apiKeyOnlyTarget.model).toBe("local-s1");
    expect(apiKeyOnlyTarget.apiKey).toBe("api-only-key");

    // readProviderCredentialsFromEnv preserves partial custom keys for pairing with config.customEndpoint
    expect(readProviderCredentialsFromEnv({ SYSTEMONE_API_KEY: "env-only-key" })).toEqual({
      custom: { apiKey: "env-only-key" },
    });

    // Missing custom API key throws ProviderRequestError
    expect(() => resolveProviderTarget("custom", {}, customCfg.customEndpoint)).toThrow(
      ProviderRequestError,
    );

    // Invalid endpoint overrides on subq, liquid, and custom throw ProviderRequestError
    expect(() =>
      resolveProviderTarget("subq", { subq: { apiKey: "k1", endpoint: "not-a-url" } }),
    ).toThrow(ProviderRequestError);
    expect(() =>
      resolveProviderTarget("liquid", { liquid: { apiKey: "k2", endpoint: "ftp://bad.test" } }),
    ).toThrow(ProviderRequestError);
    expect(() =>
      resolveProviderTarget("custom", {
        custom: { apiKey: "k3", endpoint: "file:///etc/passwd", model: "m" },
      }),
    ).toThrow(ProviderRequestError);
  });

  test("default env reader reads ambient process.env when env argument is omitted", () => {
    const keys = [
      "SUBQ_API_KEY",
      "LIQUID_API_KEY",
      "SYSTEMONE_ENDPOINT",
      "SYSTEMONE_MODEL",
      "SYSTEMONE_API_KEY",
      "INBOUND_GUARD_MODE",
    ] as const;
    const saved = new Map<string, string | undefined>();
    for (const key of keys) {
      saved.set(key, process.env[key]);
      delete process.env[key];
    }

    try {
      process.env.LIQUID_API_KEY = "ambient-liquid-key";
      const resolved = resolveInboundFromEnv();
      expect(resolved.config).toEqual(createSocial17Config("liquid"));
      expect(resolved.credentials).toEqual({ liquid: { apiKey: "ambient-liquid-key" } });
    } finally {
      for (const key of keys) {
        const prev = saved.get(key);
        if (prev === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = prev;
        }
      }
    }
  });
});
