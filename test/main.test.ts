import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { classifierConfigSchema } from "../src/classifier.ts";
import { createSocial17Config } from "../src/probes.ts";

const mainPath = new URL("../src/main.ts", import.meta.url).pathname;

const cleanup: (() => Promise<unknown> | void)[] = [];
afterEach(async () => {
  for (const close of cleanup.splice(0)) await close();
});

const STRIPPED_ENV_KEYS = new Set<string>([
  "SUBQ_API_KEY",
  "LIQUID_API_KEY",
  "SYSTEMONE_ENDPOINT",
  "SYSTEMONE_MODEL",
  "SYSTEMONE_API_KEY",
  "INBOUND_GUARD_MODE",
  "INBOUND_GUARD_CONFIG",
]);

function cleanEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && !STRIPPED_ENV_KEYS.has(key)) {
      env[key] = value;
    }
  }
  return { ...env, ...extra };
}

async function scratchDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "inbound-guard-main-"));
  cleanup.push(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

const jsonRpcMessageSchema = z.looseObject({
  id: z.number().optional(),
  result: z.unknown().optional(),
  error: z.unknown().optional(),
});

const listedSchema = z.looseObject({
  tools: z.array(z.looseObject({ name: z.string() })),
});

const calledSchema = z.looseObject({
  content: z.array(z.looseObject({ text: z.string() })),
  isError: z.boolean().optional(),
});

const initializeResultSchema = z.looseObject({
  protocolVersion: z.string(),
  serverInfo: z.looseObject({ name: z.string(), version: z.string() }),
});

async function readJsonRpcReplies(
  stdout: ReadableStream<Uint8Array>,
  expectedCount: number,
): Promise<Map<number, z.infer<typeof jsonRpcMessageSchema>>> {
  const answers = new Map<number, z.infer<typeof jsonRpcMessageSchema>>();
  const reader = stdout.getReader();
  const decoder = new TextDecoder();
  let buffered = "";

  try {
    while (answers.size < expectedCount) {
      const { value, done } = await reader.read();
      if (done) break;
      buffered += decoder.decode(value, { stream: true });
      let end: number;
      while ((end = buffered.indexOf("\n")) >= 0) {
        const line = buffered.slice(0, end);
        buffered = buffered.slice(end + 1);
        if (line.trim().length === 0) continue;
        const parsed = jsonRpcMessageSchema.parse(JSON.parse(line));
        if (typeof parsed.id === "number") {
          answers.set(parsed.id, parsed);
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
  return answers;
}

describe("CLI subcommands & help", () => {
  test("--help and subcommand --help exit 0 with clear documentation", async () => {
    for (const [args, snippet] of [
      [["--help"], "inbound-guard-mcp"],
      [["mcp", "--help"], "SUBQ_API_KEY"],
      [["packs", "--help"], "--json"],
      [["recipes", "--help"], "--secondary-provider"],
    ] as const) {
      const proc = Bun.spawn([process.execPath, mainPath, ...args], {
        env: cleanEnv(),
        stdout: "pipe",
        stderr: "pipe",
      });
      const out = await new Response(proc.stdout).text();
      expect(await proc.exited).toBe(0);
      expect(out).toContain(snippet);
    }
  });

  test("packs --json emits all 5 packs and 17 unique probes", async () => {
    const proc = Bun.spawn([process.execPath, mainPath, "packs", "--json"], {
      env: cleanEnv(),
      stdout: "pipe",
      stderr: "pipe",
    });
    const out = await new Response(proc.stdout).text();
    expect(await proc.exited).toBe(0);

    const packsSchema = z.array(
      z.object({
        id: z.string(),
        probes: z.array(z.object({ id: z.string() })),
      }),
    );
    const packs = packsSchema.parse(JSON.parse(out));
    expect(packs.length).toBe(5);
    const allIds = packs.flatMap((p) => p.probes.map((pr) => pr.id));
    expect(allIds.length).toBe(17);
    expect(new Set(allIds).size).toBe(17);
  });

  test("recipes emits 4 valid starter configs and supports single-recipe export", async () => {
    const allProc = Bun.spawn([process.execPath, mainPath, "recipes"], {
      env: cleanEnv(),
      stdout: "pipe",
      stderr: "pipe",
    });
    const allOut = await new Response(allProc.stdout).text();
    expect(await allProc.exited).toBe(0);

    const allMap = z.record(z.string(), classifierConfigSchema).parse(JSON.parse(allOut));
    expect(Object.keys(allMap).toSorted()).toEqual([
      "social-17",
      "social-17-cascade",
      "social-17-ensemble",
      "social-lean-11",
    ]);

    const oneProc = Bun.spawn(
      [process.execPath, mainPath, "recipes", "-r", "social-17-cascade", "-p", "subq", "-s", "liquid"],
      { env: cleanEnv(), stdout: "pipe", stderr: "pipe" },
    );
    const oneOut = await new Response(oneProc.stdout).text();
    expect(await oneProc.exited).toBe(0);
    const parsedOne = classifierConfigSchema.parse(JSON.parse(oneOut));
    expect(parsedOne.provider).toBe("subq");
    expect(parsedOne.secondStage.kind).toBe("cascade");
  });

  test("unknown subcommands, unknown flags, duplicate flags, and bad recipe combinations exit non-zero", async () => {
    const badInvocations: readonly (readonly string[])[] = [
      ["bogus"],
      ["mcp", "--unknown"],
      ["packs", "--bogus"],
      ["packs", "-j", "--json"],
      ["recipes", "-r", "nonexistent"],
      ["recipes", "-r", "social-17", "-p", "subq", "-s", "liquid"],
      ["recipes", "-r", "social-17-cascade", "-p", "subq", "-s", "subq"],
      ["recipes", "-p", "subq", "-p", "liquid"],
    ];

    for (const args of badInvocations) {
      const proc = Bun.spawn([process.execPath, mainPath, ...args], {
        env: cleanEnv(),
        stdout: "pipe",
        stderr: "pipe",
      });
      const err = await new Response(proc.stderr).text();
      const code = await proc.exited;
      expect(code).not.toBe(0);
      expect(err).toContain("inbound-guard-mcp:");
    }
  });
});

describe("mcp subprocess E2E", () => {
  test("with no keys, modern 2026-07-28 handshake lists `check` and returns setup error on call", async () => {
    const proc = Bun.spawn([process.execPath, mainPath, "mcp"], {
      env: cleanEnv(),
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    const meta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "e2e-modern", version: "1" },
      "io.modelcontextprotocol/clientCapabilities": {},
    };

    proc.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: meta } })}\n`,
    );
    proc.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "check", arguments: { text: "Hello!" }, _meta: meta },
      })}\n`,
    );
    await proc.stdin.flush();

    const replies = await readJsonRpcReplies(proc.stdout, 2);
    proc.stdin.end();
    proc.kill();
    await proc.exited;

    const listed = listedSchema.parse(replies.get(1)?.result);
    expect(listed.tools.map((t) => t.name)).toEqual(["check"]);

    const called = calledSchema.parse(replies.get(2)?.result);
    expect(called.isError).toBe(true);
    expect(called.content[0]?.text).toContain("SUBQ_API_KEY");
    expect(called.content[0]?.text).toContain("LIQUID_API_KEY");
  });

  test("with no keys, legacy 2025-11-25 initialize handshake lists `check` and returns setup error on call", async () => {
    const proc = Bun.spawn([process.execPath, mainPath, "mcp"], {
      env: cleanEnv(),
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    proc.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "e2e-legacy", version: "1" },
        },
      })}\n`,
    );
    proc.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} })}\n`,
    );
    proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`);
    proc.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "check", arguments: { text: "Hello legacy!" } },
      })}\n`,
    );
    await proc.stdin.flush();

    const replies = await readJsonRpcReplies(proc.stdout, 3);
    proc.stdin.end();
    proc.kill();
    await proc.exited;

    const init = initializeResultSchema.parse(replies.get(1)?.result);
    expect(init.serverInfo.name).toBe("inbound-guard-mcp");

    const listed = listedSchema.parse(replies.get(2)?.result);
    expect(listed.tools.map((t) => t.name)).toEqual(["check"]);

    const called = calledSchema.parse(replies.get(3)?.result);
    expect(called.isError).toBe(true);
    expect(called.content[0]?.text).toContain("SUBQ_API_KEY");
    expect(called.content[0]?.text).toContain("LIQUID_API_KEY");
  });

  test("mcp --config and invalid env combinations exit non-zero atomically with clear stderr diagnostics", async () => {
    const dir = await scratchDir();

    const badJsonPath = join(dir, "bad.json");
    await writeFile(badJsonPath, "{ not valid json", "utf8");

    const invalidSchemaPath = join(dir, "bad-schema.json");
    await writeFile(invalidSchemaPath, JSON.stringify({ provider: "subq" }), "utf8");

    const validConfigPath = join(dir, "valid.json");
    await writeFile(validConfigPath, JSON.stringify(createSocial17Config("subq")), "utf8");

    const failureCases: readonly [readonly string[], Record<string, string>, string][] = [
      [["mcp", "--config", join(dir, "missing.json")], {}, "Failed to read config file"],
      [["mcp", "--config", badJsonPath], {}, "Invalid JSON in config file"],
      [["mcp", "--config", invalidSchemaPath], {}, "Invalid ClassifierConfig"],
      [["mcp", "--config", validConfigPath], {}, "SUBQ_API_KEY"],
      [["mcp"], { INBOUND_GUARD_CONFIG: join(dir, "missing-env.json") }, "Failed to read config file"],
      [
        ["mcp", "--config", validConfigPath],
        { SUBQ_API_KEY: "k", INBOUND_GUARD_MODE: "ensemble" },
        "INBOUND_GUARD_MODE cannot be combined",
      ],
      [["mcp"], { INBOUND_GUARD_MODE: "bogus" }, "Invalid INBOUND_GUARD_MODE"],
      [
        ["mcp"],
        { SUBQ_API_KEY: "only-one", INBOUND_GUARD_MODE: "ensemble" },
        "requires both SUBQ_API_KEY and LIQUID_API_KEY",
      ],
      [
        ["mcp"],
        { SYSTEMONE_ENDPOINT: "http://127.0.0.1:8080/v1/systemone" },
        "SYSTEMONE_MODEL",
      ],
    ];

    for (const [args, extraEnv, expectedStderr] of failureCases) {
      const proc = Bun.spawn([process.execPath, mainPath, ...args], {
        env: cleanEnv(extraEnv),
        stdout: "pipe",
        stderr: "pipe",
      });
      const err = await new Response(proc.stderr).text();
      const code = await proc.exited;
      expect(code).not.toBe(0);
      expect(err).toContain(expectedStderr);
    }
  });
});
