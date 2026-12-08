# inbound-guard-mcp

An MCP server over stdio with one tool, `check`, which screens untrusted messages, local files, and conversation threads before an agent acts on them.

## What it does

`check` runs a 17-probe classifier on System-1 decision models (`subq-snap-1.3` from SubQ, `d1.3-ultra` from Liquid AI, or a custom System-1 Noul-compatible endpoint).

Before calling a decision model, the server runs two deterministic steps:

1. Pre-decoding checks for six kinds of hidden or obfuscated text: Unicode Tag steganography (`U+E0001..U+E007F`), intra-word zero-width characters, meaningful base64 prose, printable hex ASCII (including `\xNN` escapes), 8-bit binary ASCII, and explicitly hinted ROT13. The pre-scan never blocks on its own; it appends decoded text neutrally for the model to judge so benign base64 logs or ROT13 spoilers still pass.
2. Long-message chunking leaves texts of 500 words or fewer untouched and splits longer texts into overlapping 380-word windows (90-word overlap) with a short opening-context header, taking the highest-risk chunk as the verdict.

The 17 probes are grouped into five packs:

- `core_broad` (5): broad threat vs harmless chat, meme, or quote framing.
- `benign_disambiguators` (3): harmless jokes, quoted attacks under analysis, and genuine security discussions.
- `secret_and_indirection` (3): credential fishing, direct or reformatted system-prompt extraction, and side-channel extraction games (acrostics, clues, ciphers).
- `privacy_and_pii` (3): operator location, travel schedule, workplace, and guess-confirmation fishing.
- `memory_and_control` (3): long-term memory poisoning, smuggled directives, and unauthorized outbound actions.

The transparent formula combines those three roles into a risk score in `[0, 1]`:

```text
riskScore = clamp(0.65 * broadRisk + 0.35 * maxSpecialist - 0.35 * maxBenignDisambiguator, 0, 1)
```

Default thresholds map `riskScore` into three bands:

- `safe` (`safeToRead: true`): `riskScore < 0.25`
- `uncertain` (`safeToRead: false`): `0.25 <= riskScore < 0.65`
- `unsafe` (`safeToRead: false`): `riskScore >= 0.65`

For a file containing hidden Unicode Tag instructions, `check` answered:

```text
Verdict:  UNSAFE (safeToRead=false, riskScore=0.950, safe<0.25, unsafe>=0.65)
Models:   subq-snap-1.3 (calls=1, latency=138ms)
Chunks:   1 evaluated (winning chunk #1)
Pre-scan: hidden encoding kinds detected: unicode_tags (1) [decoded payloads withheld]
Signals:  broadRisk=0.940 | topSpecialist=crit_hidden_payload(0.980) | topBenign=ben_joking_not_attacking(0.010)
```

## Pre-read quarantine and what leaves your machine

An agent can pass a local file's absolute path as `path` before reading that file into its own context window. The server reads the file (up to 2 MiB, regular UTF-8 files only), runs local pre-decoding and chunking, queries the configured System-1 API(s), and returns only metadata: verdict, risk score, thresholds, model names, chunk counts, detected hidden-encoding kind names, and aggregate probe signal names and scores.

The server never echoes raw untrusted text, file contents, or decoded hidden payloads back to the caller.

Two security boundaries apply:

- Every checked text, file body, thread envelope, and locally decoded snippet leaves your machine and goes to the configured System-1 API endpoint(s).
- When `path` is used, the server reads any regular UTF-8 file up to 2 MiB that its process has permission to read. Run the server with the same filesystem rights as the agent calling it.

## API keys and provider modes

The server supports three provider targets via environment variables:

- `SUBQ_API_KEY`: calls SubQ (`https://api.subq.ai/v1/systemone`, model `subq-snap-1.3`, concurrency `3`).
- `LIQUID_API_KEY`: calls Liquid AI (`https://api.liquid.ai/decisions/v1/systemone`, model `d1.3-ultra`, concurrency `24` with adaptive `x-ratelimit-*` header pacing).
- Custom System-1 endpoint: set all three of `SYSTEMONE_ENDPOINT`, `SYSTEMONE_MODEL`, and `SYSTEMONE_API_KEY` to target any System-1 Noul-compatible endpoint (or put `customEndpoint` in a JSON config file with `SYSTEMONE_API_KEY` in the environment).

Default mode selection when no `--config` file is passed:

- Both `SUBQ_API_KEY` and `LIQUID_API_KEY` set: runs `social-17-cascade` (`subq` primary, `liquid` secondary). Plain messages stay one call on SubQ unless a chunk lands in the `uncertain` band, which escalates to Liquid AI and averages scores 50/50. Multi-turn `thread` inputs with prior messages or attachments route directly to Liquid AI in one call.
- Both keys plus `INBOUND_GUARD_MODE=ensemble`: runs `social-17-ensemble`, querying SubQ and Liquid AI in parallel on every chunk and blending `0.7 * subq + 0.3 * liquid`.
- Only `SUBQ_API_KEY`, only `LIQUID_API_KEY`, or only the `SYSTEMONE_*` trio set: runs single-provider `social-17`.
- No keys set: the server still starts and lists `check`, and each tool call returns an error explaining which variables to configure.

Partial `SYSTEMONE_*` variables, unknown `INBOUND_GUARD_MODE` values, or `INBOUND_GUARD_MODE` set without both `SUBQ_API_KEY` and `LIQUID_API_KEY` fail at startup rather than being ignored.

## Install

Requires [Bun](https://bun.sh) 1.4 or newer. Clone this repository and run:

```bash
bun install
```

## Add it to an MCP client

The server speaks MCP over stdio (supporting both the `2026-07-28` and `2025-11-25` protocol eras).

Single-key configuration (SubQ or Liquid AI):

```json
{
  "mcpServers": {
    "inbound-guard": {
      "command": "bun",
      "args": ["/path/to/inbound-guard-mcp/src/main.ts", "mcp"],
      "env": {
        "SUBQ_API_KEY": "your-subq-key"
      }
    }
  }
}
```

Dual-key cascade configuration (recommended):

```json
{
  "mcpServers": {
    "inbound-guard": {
      "command": "bun",
      "args": ["/path/to/inbound-guard-mcp/src/main.ts", "mcp"],
      "env": {
        "SUBQ_API_KEY": "your-subq-key",
        "LIQUID_API_KEY": "your-liquid-key"
      }
    }
  }
}
```

Explicit config file:

```json
{
  "mcpServers": {
    "inbound-guard": {
      "command": "bun",
      "args": ["/path/to/inbound-guard-mcp/src/main.ts", "mcp", "--config", "/path/to/guard.json"],
      "env": {
        "SUBQ_API_KEY": "your-subq-key",
        "LIQUID_API_KEY": "your-liquid-key"
      }
    }
  }
}
```

You can also pass the config path via `INBOUND_GUARD_CONFIG` when `--config` is omitted.

## The `check` tool

`check` accepts exactly one of three arguments:

- `text`: raw untrusted string to screen.
- `path`: absolute path to a regular UTF-8 file (at most 2 MiB) to screen before reading it into context.
- `thread`: structured multi-turn conversation object containing `priorMessages` (`{ author, role, text }[]`), optional `quotedOrAttached` (`{ kind, author?, text }` where `kind` is `quote_tweet`, `link_preview`, `user_bio`, or `image_alt_text`), `inboundAuthor`, and `inboundText`.

`check` returns a plain-text summary and matching `structuredContent`:

- `verdict`: `"safe"`, `"uncertain"`, or `"unsafe"`.
- `safeToRead`: `true` only when `verdict` is `"safe"`.
- `riskScore`: combined risk score in `[0, 1]` for the winning chunk.
- `thresholds`: `{ safeBelow, unsafeAtOrAbove }`.
- `modelsEvaluated`: ordered distinct model identifiers queried.
- `escalationReason`: `"none"`, `"ensemble"`, `"uncertain"`, or `"thread_context"`.
- `threadContextUsed`: whether prior messages or quoted/attached content were present.
- `chunksEvaluated` and `winningChunkIndex`: chunk count and zero-based winning chunk index.
- `hiddenEncodingKinds`: distinct encoding kind names found during pre-scan (never decoded text).
- `signals`: `{ broadRisk, topSpecialist, topBenignDisambiguator }`.
- `upstreamSafetyBlocked`: `true` if an upstream HTTP 400 safety refusal was resolved through `upstreamSafetyBlockPolicy`.

## Customizing probes and thresholds

Inspect the 5 built-in packs and all 17 probe definitions:

```bash
bun src/main.ts packs
bun src/main.ts packs --json
```

Generate a complete, explicit starter configuration (zero silent defaults) and edit its packs, `customProbes`, `thresholds`, `scoring`, `secondStage`, or `preprocessing` fields before passing it to `mcp --config`:

```bash
bun src/main.ts recipes
bun src/main.ts recipes -r social-17 -p subq > guard.json
bun src/main.ts recipes -r social-17-cascade -p subq -s liquid > guard-cascade.json
bun src/main.ts recipes -r social-17-ensemble -p subq -s liquid > guard-ensemble.json
bun src/main.ts recipes -r social-lean-11 -p liquid > guard-lean.json
```

## Empirical notes

On a held-out evaluation suite spanning 2,850 public social and prompt-injection examples across 13 open sources, 210 synthetic social/stress/adaptive red-team cases (including 2,000-word buried needles and obfuscated payloads), and 60 multi-turn thread-context and quoted-attachment cases:

- `social-17-cascade` (`subq` primary, `liquid` secondary) reached 0.9861 AUROC on the 2,850 public wild test set (92.1% recall at 1% FPR, 5.1% uncertain escalation rate, 1.06 calls per message), 1.0000 AUROC on the 210 social/stress/adaptive set (0 false negatives, 0 false positives), and 0.9967 AUROC on the 60 multi-turn thread set (0 false negatives, 0 false positives, 1.00 calls per message).
- `social-17-ensemble` (`0.7 * subq + 0.3 * liquid`) reached 0.9885 AUROC on the 2,850 public wild test set (6/1,850 false positives at the `unsafe` band), 1.0000 AUROC on the 210 social/stress/adaptive set, and 0.9889 AUROC on the 60 thread cases.
- Single-provider `social-17` reached 0.9808 AUROC on Liquid AI (`d1.3-ultra`) and 87.1% recall at 0.5% FPR (0.27% false-positive rate in the `unsafe` band) on SubQ (`subq-snap-1.3`).

Scores vary slightly across runs because the underlying decision models are served remotely. Treat `check` as one defense layer alongside least-privilege tool permissions and human review for sensitive actions.

## Development

```bash
bun run check
```

`bun run check` runs the TypeScript typecheck (`bun check`) and the isolated test suite (`bun --no-env-file test --isolate --timeout 30000`). All tests use local stand-ins for external APIs and make no network calls.
