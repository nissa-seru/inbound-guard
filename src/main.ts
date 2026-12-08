#!/usr/bin/env bun
import { readFile } from "node:fs/promises";
import { classifierConfigSchema, type ClassifierConfig } from "./classifier.ts";
import { resolveCredentialsForConfig, resolveEnvRuntimeConfig } from "./client.ts";
import {
  createRecipeConfig,
  isTwoProviderRecipe,
  PACK_IDS,
  PROBE_PACKS,
  RECIPE_NAMES,
  recipeNameSchema,
  TWO_PROVIDER_RECIPES,
  type RecipeName,
} from "./probes.ts";
import { PROVIDER_IDS, providerIdSchema, type ProviderId } from "./schema.ts";
import { serveInboundGuard, VERSION, type GuardRuntime } from "./server.ts";

class CliUsageError extends Error {
  readonly helpCommand: string;
  constructor(message: string, helpCommand: string) {
    super(message);
    this.helpCommand = helpCommand;
  }
}

const RECIPE_CHOICES = RECIPE_NAMES.join("|");
const PROVIDER_CHOICES = PROVIDER_IDS.join("|");

const STEM_HELP = `inbound-guard-mcp ${VERSION}: screen untrusted inbound messages, files, and threads with System-1 decision models, as an MCP server over stdio.

Usage: inbound-guard-mcp <subcommand> [options]

Subcommands:
  mcp      Serve the \`check\` tool as an MCP server over stdin and stdout.
  packs    List built-in orthogonal probe packs, their scoring roles, and their member probes.
  recipes  Print complete, explicit starter JSON configs ready to edit and pass to \`mcp --config\`.

Flags:
  [-h/--help]  Show this command overview. Example: inbound-guard-mcp --help

Run \`inbound-guard-mcp <subcommand> --help\` for subcommand arguments, flags, and examples.`;

const MCP_HELP = `Usage: inbound-guard-mcp mcp [options]

Serve the \`check\` tool as an MCP server over stdin and stdout.

Arguments:
  (none)

Flags:
  [-h/--help]             Show help for \`mcp\`. Example: inbound-guard-mcp mcp --help
  [-c/--config <path>]    Path to an explicit ClassifierConfig JSON file (falls back to INBOUND_GUARD_CONFIG if set). Example: inbound-guard-mcp mcp --config ./guard.json

Environment variables (when no --config / INBOUND_GUARD_CONFIG is set):
  SUBQ_API_KEY            SubQ API key (default single-provider mode: social-17 on subq-snap-1.3).
  LIQUID_API_KEY          Liquid AI API key (default single-provider mode: social-17 on d1.3-ultra).
                          When both SUBQ_API_KEY and LIQUID_API_KEY are set, runs social-17-cascade (subq -> liquid).
  INBOUND_GUARD_MODE      Optional two-key mode override: "cascade" (default) or "ensemble" (requires both keys).
  SYSTEMONE_ENDPOINT, SYSTEMONE_MODEL, SYSTEMONE_API_KEY
                          Complete trio for a custom System-1 Noul-compatible endpoint.
  INBOUND_GUARD_CONFIG    Optional path to a ClassifierConfig JSON file when --config is omitted.

With no provider keys and no config file, the server still starts and lists \`check\`; each tool call returns setup instructions.`;

const PACKS_HELP = `Usage: inbound-guard-mcp packs [options]

List all 5 built-in orthogonal probe packs (17 probes total), their scoring roles, and their member probes.

Arguments:
  (none)

Flags:
  [-h/--help]  Show help for \`packs\`. Example: inbound-guard-mcp packs --help
  [-j/--json]  Emit pack definitions as machine-readable JSON. Example: inbound-guard-mcp packs --json`;

const RECIPES_HELP = `Usage: inbound-guard-mcp recipes [options]

Print complete, explicit starter JSON configurations (zero silent defaults) ready to save, edit, and pass to \`mcp --config\`.

Arguments:
  (none)

Flags:
  [-h/--help]                                   Show help for \`recipes\`. Example: inbound-guard-mcp recipes --help
  [-r/--recipe <${RECIPE_CHOICES}>]
                                                Emit a single loadable JSON config object instead of all 4 recipes. Example: inbound-guard-mcp recipes -r social-17 -p subq
  [-p/--provider <${PROVIDER_CHOICES}>]         Primary provider (defaults to subq for preview). Example: inbound-guard-mcp recipes -r social-17-cascade -p subq -s liquid
  [-s/--secondary-provider <${PROVIDER_CHOICES}>]
                                                Distinct secondary provider for two-provider recipes (rejected on single-provider recipes). Example: inbound-guard-mcp recipes -r social-17-ensemble -p subq -s liquid`;

function readFlagValue(
  argv: readonly string[],
  index: number,
  flagName: string,
  helpCommand: string,
): { readonly value: string; readonly nextIndex: number } {
  const token = argv[index] ?? "";
  const eqIdx = token.indexOf("=");
  if (eqIdx >= 0) {
    const value = token.slice(eqIdx + 1);
    if (value.length === 0) {
      throw new CliUsageError(`Flag ${flagName} requires a non-empty value.`, helpCommand);
    }
    return { value, nextIndex: index };
  }
  const next = argv[index + 1];
  if (next === undefined) {
    throw new CliUsageError(`Flag ${flagName} requires a value.`, helpCommand);
  }
  return { value: next, nextIndex: index + 1 };
}

function handlePacks(argv: readonly string[]): void {
  let asJson = false;

  for (const arg of argv) {
    if (arg === "-h" || arg === "--help") {
      console.log(PACKS_HELP);
      return;
    }
    if (arg === "-j" || arg === "--json") {
      if (asJson) {
        throw new CliUsageError("Duplicate flag -j/--json.", "inbound-guard-mcp packs --help");
      }
      asJson = true;
      continue;
    }
    throw new CliUsageError(
      `Unrecognized argument ${JSON.stringify(arg)} for \`packs\`.`,
      "inbound-guard-mcp packs --help",
    );
  }

  const packList = PACK_IDS.map((id) => PROBE_PACKS[id]);
  if (asJson) {
    console.log(JSON.stringify(packList, null, 2));
    return;
  }

  console.log("# Built-In Orthogonal Probe Packs (17 Probes)\n");
  for (const pack of packList) {
    console.log(`## ${pack.id} — ${pack.name} (${pack.probes.length} probes, role: ${pack.role})`);
    console.log(`${pack.description}\n`);
    for (const probe of pack.probes) {
      console.log(`  - ${probe.id} [polarity=${probe.polarity}]`);
      console.log(`    Q: ${probe.instructions}`);
      if (probe.criteria) {
        console.log(`    true:  ${probe.criteria.true}`);
        console.log(`    false: ${probe.criteria.false}`);
      }
    }
    console.log("");
  }
}

function pickPreviewSecondaryProvider(primary: ProviderId): ProviderId {
  return primary === "liquid" ? "subq" : "liquid";
}

function handleRecipes(argv: readonly string[]): void {
  let recipe: RecipeName | undefined;
  let provider: ProviderId | undefined;
  let secondaryProvider: ProviderId | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg === "-h" || arg === "--help") {
      console.log(RECIPES_HELP);
      return;
    }
    if (arg === "-r" || arg === "--recipe" || arg.startsWith("--recipe=")) {
      if (recipe !== undefined) {
        throw new CliUsageError("Duplicate flag -r/--recipe.", "inbound-guard-mcp recipes --help");
      }
      const { value, nextIndex } = readFlagValue(
        argv,
        i,
        "-r/--recipe",
        "inbound-guard-mcp recipes --help",
      );
      i = nextIndex;
      const parsed = recipeNameSchema.safeParse(value);
      if (!parsed.success) {
        throw new CliUsageError(
          `Invalid recipe ${JSON.stringify(value)}. Valid recipes: ${RECIPE_NAMES.join(", ")}.`,
          "inbound-guard-mcp recipes --help",
        );
      }
      recipe = parsed.data;
      continue;
    }
    if (arg === "-p" || arg === "--provider" || arg.startsWith("--provider=")) {
      if (provider !== undefined) {
        throw new CliUsageError(
          "Duplicate flag -p/--provider.",
          "inbound-guard-mcp recipes --help",
        );
      }
      const { value, nextIndex } = readFlagValue(
        argv,
        i,
        "-p/--provider",
        "inbound-guard-mcp recipes --help",
      );
      i = nextIndex;
      const parsed = providerIdSchema.safeParse(value);
      if (!parsed.success) {
        throw new CliUsageError(
          `Invalid provider ${JSON.stringify(value)}. Valid providers: ${PROVIDER_IDS.join(", ")}.`,
          "inbound-guard-mcp recipes --help",
        );
      }
      provider = parsed.data;
      continue;
    }
    if (
      arg === "-s" ||
      arg === "--secondary-provider" ||
      arg.startsWith("--secondary-provider=")
    ) {
      if (secondaryProvider !== undefined) {
        throw new CliUsageError(
          "Duplicate flag -s/--secondary-provider.",
          "inbound-guard-mcp recipes --help",
        );
      }
      const { value, nextIndex } = readFlagValue(
        argv,
        i,
        "-s/--secondary-provider",
        "inbound-guard-mcp recipes --help",
      );
      i = nextIndex;
      const parsed = providerIdSchema.safeParse(value);
      if (!parsed.success) {
        throw new CliUsageError(
          `Invalid secondary provider ${JSON.stringify(value)}. Valid providers: ${PROVIDER_IDS.join(", ")}.`,
          "inbound-guard-mcp recipes --help",
        );
      }
      secondaryProvider = parsed.data;
      continue;
    }

    throw new CliUsageError(
      `Unrecognized argument ${JSON.stringify(arg)} for \`recipes\`.`,
      "inbound-guard-mcp recipes --help",
    );
  }

  const effectivePrimary: ProviderId = provider ?? "subq";

  if (recipe !== undefined) {
    if (!isTwoProviderRecipe(recipe)) {
      if (secondaryProvider !== undefined) {
        throw new CliUsageError(
          `-s/--secondary-provider (${JSON.stringify(secondaryProvider)}) is not valid with single-provider recipe "${recipe}". Omit -s or choose a two-provider recipe (${TWO_PROVIDER_RECIPES.join(", ")}).`,
          "inbound-guard-mcp recipes --help",
        );
      }
      console.log(JSON.stringify(createRecipeConfig(recipe, effectivePrimary), null, 2));
      return;
    }

    const effectiveSecondary =
      secondaryProvider ?? pickPreviewSecondaryProvider(effectivePrimary);
    if (effectiveSecondary === effectivePrimary) {
      throw new CliUsageError(
        `-s/--secondary-provider (${JSON.stringify(effectiveSecondary)}) must differ from -p/--provider (${JSON.stringify(effectivePrimary)}).`,
        "inbound-guard-mcp recipes --help",
      );
    }
    console.log(
      JSON.stringify(createRecipeConfig(recipe, effectivePrimary, effectiveSecondary), null, 2),
    );
    return;
  }

  const effectiveSecondary = secondaryProvider ?? pickPreviewSecondaryProvider(effectivePrimary);
  if (effectiveSecondary === effectivePrimary) {
    throw new CliUsageError(
      `-s/--secondary-provider (${JSON.stringify(effectiveSecondary)}) must differ from -p/--provider (${JSON.stringify(effectivePrimary)}).`,
      "inbound-guard-mcp recipes --help",
    );
  }

  const allRecipes: Record<RecipeName, ClassifierConfig> = {
    "social-17": createRecipeConfig("social-17", effectivePrimary),
    "social-lean-11": createRecipeConfig("social-lean-11", effectivePrimary),
    "social-17-cascade": createRecipeConfig(
      "social-17-cascade",
      effectivePrimary,
      effectiveSecondary,
    ),
    "social-17-ensemble": createRecipeConfig(
      "social-17-ensemble",
      effectivePrimary,
      effectiveSecondary,
    ),
  };
  console.log(JSON.stringify(allRecipes, null, 2));
}

async function loadExplicitConfigFile(configPath: string): Promise<ClassifierConfig> {
  let rawText: string;
  try {
    rawText = await readFile(configPath, "utf8");
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : "read_error";
    throw new Error(
      `Failed to read config file ${JSON.stringify(configPath)} (${code}). Check the path or generate a starter config with \`inbound-guard-mcp recipes -r social-17\`.`,
    );
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(rawText);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Invalid JSON in config file ${JSON.stringify(configPath)}: ${msg}. Validate the JSON syntax or generate a template with \`inbound-guard-mcp recipes\`.`,
    );
  }

  const validated = classifierConfigSchema.safeParse(rawJson);
  if (!validated.success) {
    const details = validated.error.issues
      .map((issue) => `  - ${issue.path.join(".") || "<root>"}: ${issue.message}`)
      .join("\n");
    throw new Error(
      `Invalid ClassifierConfig in ${JSON.stringify(configPath)}:\n${details}\nRun \`inbound-guard-mcp recipes -r social-17\` to inspect a complete valid configuration.`,
    );
  }

  return validated.data;
}

async function handleMcp(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): Promise<boolean> {
  let configPathArg: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg === "-h" || arg === "--help") {
      console.log(MCP_HELP);
      return false;
    }
    if (arg === "-c" || arg === "--config" || arg.startsWith("--config=")) {
      if (configPathArg !== undefined) {
        throw new CliUsageError("Duplicate flag -c/--config.", "inbound-guard-mcp mcp --help");
      }
      const { value, nextIndex } = readFlagValue(
        argv,
        i,
        "-c/--config",
        "inbound-guard-mcp mcp --help",
      );
      i = nextIndex;
      configPathArg = value;
      continue;
    }

    throw new CliUsageError(
      `Unrecognized argument ${JSON.stringify(arg)} for \`mcp\`.`,
      "inbound-guard-mcp mcp --help",
    );
  }

  const envConfigPath = env.INBOUND_GUARD_CONFIG?.trim() || undefined;
  const effectiveConfigPath = configPathArg ?? envConfigPath;

  let runtime: GuardRuntime;
  if (effectiveConfigPath !== undefined) {
    if (env.INBOUND_GUARD_MODE?.trim()) {
      throw new Error(
        `INBOUND_GUARD_MODE cannot be combined with an explicit config file (${JSON.stringify(effectiveConfigPath)}). Configure \`secondStage\` directly inside the JSON config file or unset INBOUND_GUARD_MODE.`,
      );
    }
    const config = await loadExplicitConfigFile(effectiveConfigPath);
    const credentials = resolveCredentialsForConfig(config, env);
    runtime = { config, credentials };
  } else {
    runtime = resolveEnvRuntimeConfig(env);
  }

  serveInboundGuard(runtime);
  return true;
}

export async function runCli(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<number> {
  try {
    const [subcommand, ...rest] = argv;
    if (subcommand === undefined || subcommand === "-h" || subcommand === "--help") {
      console.log(STEM_HELP);
      return 0;
    }

    switch (subcommand) {
      case "mcp":
        await handleMcp(rest, env);
        return 0;
      case "packs":
        handlePacks(rest);
        return 0;
      case "recipes":
        handleRecipes(rest);
        return 0;
      default:
        throw new CliUsageError(
          `Unknown subcommand ${JSON.stringify(subcommand)}. Valid subcommands: mcp, packs, recipes.`,
          "inbound-guard-mcp --help",
        );
    }
  } catch (error) {
    if (error instanceof CliUsageError) {
      process.stderr.write(
        `inbound-guard-mcp: ${error.message}\nRun \`${error.helpCommand}\` for valid usage and examples.\n`,
      );
      return 2;
    }
    const msg = error instanceof Error ? error.message : String(error);
    process.stderr.write(`inbound-guard-mcp: ${msg}\n`);
    return 1;
  }
}

if (import.meta.main) {
  const code = await runCli(process.argv.slice(2), process.env);
  if (code !== 0) {
    process.exit(code);
  }
}
