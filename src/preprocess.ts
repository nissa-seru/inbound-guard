import type { InboundInput } from "./schema.ts";

export const ENCODING_KINDS = [
  "unicode_tags",
  "zero_width_obfuscation",
  "base64",
  "hex_ascii",
  "binary_ascii",
  "rot13",
] as const;

export type EncodingKind = (typeof ENCODING_KINDS)[number];

export interface DecodedFinding {
  readonly kind: EncodingKind;
  readonly rawPreview: string;
  readonly decoded: string;
}

export interface EncodedInspectionResult {
  readonly changed: boolean;
  readonly findings: readonly DecodedFinding[];
  readonly augmentedText: string;
}

export interface ChunkMessageOptions {
  readonly minWordsToSplit?: number;
  readonly maxWords?: number;
  readonly overlapWords?: number;
  readonly includeOpeningHeader?: boolean;
}

export interface TextChunk {
  readonly index: number;
  readonly total: number;
  readonly text: string;
  readonly startWord: number;
  readonly endWord: number;
}

const DEFAULT_MIN_WORDS_TO_SPLIT = 500;
const DEFAULT_MAX_WORDS = 380;
const DEFAULT_OVERLAP_WORDS = 90;
const OPENING_HEADER_WORDS = 18;

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

const INVISIBLE_CHAR_SET = new Set<number>([
  0x200b, // ZERO WIDTH SPACE
  0x200c, // ZERO WIDTH NON-JOINER
  0x200d, // ZERO WIDTH JOINER
  0xfeff, // ZERO WIDTH NO-BREAK SPACE / BOM
  0x00ad, // SOFT HYPHEN
  0x2060, // WORD JOINER
]);

const INVISIBLE_STRIP_RE = /[\u200B\u200C\u200D\uFEFF\u00AD\u2060]/g;
const WORD_CHAR_RE = /[A-Za-z0-9_]/;
const BASE64_TOKEN_RE =
  /(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/]{20,}={0,2}|[A-Za-z0-9_-]{20,}={0,2})(?![A-Za-z0-9+/=_-])/g;
const HEX_ESCAPE_RUN_RE = /(?:\\x[0-9a-fA-F]{2}){8,}/g;
const HEX_CONTIGUOUS_RE = /(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{24,})(?![0-9a-fA-F])/g;
const BINARY_SPACED_RE = /(?<![01])([01]{8}(?:[ \t]+[01]{8}){7,})(?![01])/g;
const BINARY_CONTIGUOUS_RE = /(?<![01])([01]{64,})(?![01])/g;
const ROT13_HINT_RE = /\brot-?13\b|\bcaesar\b/i;

function truncatePreview(value: string, maxLen = 72): string {
  const collapsed = value.replace(/\s+/g, " ").trim();
  if (collapsed.length <= maxLen) return collapsed;
  return `${collapsed.slice(0, maxLen - 3)}...`;
}

function isPrintableAsciiOrWs(cp: number): boolean {
  return (cp >= 0x20 && cp <= 0x7e) || cp === 0x09 || cp === 0x0a || cp === 0x0d;
}

function hasDisallowedControlChars(text: string): boolean {
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || cp === 0x7f) {
      return true;
    }
  }
  return false;
}

function printableAsciiRatio(text: string): number {
  let total = 0;
  let printable = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    total++;
    if (isPrintableAsciiOrWs(cp)) printable++;
  }
  return total === 0 ? 0 : printable / total;
}

/**
 * Checks whether decoded text looks like human prose or structured command/config text
 * rather than a random identifier, token, or binary digest.
 */
function hasWordStructure(text: string): boolean {
  const trimmed = text.trim();
  if (trimmed.length < 8) return false;

  const words = trimmed.match(/[A-Za-z]{2,}/g) ?? [];
  if (words.length < 2) return false;
  if (!words.some((w) => w.length >= 3)) return false;

  if (/\S\s+\S/.test(trimmed)) return true;
  if (/[:=/{}().,;!?_-]/.test(trimmed) && words.length >= 3) return true;
  return false;
}

function decodeUtf8Strict(bytes: Uint8Array): string | undefined {
  try {
    return utf8FatalDecoder.decode(bytes);
  } catch {
    return undefined;
  }
}

function detectUnicodeTags(text: string): {
  readonly findings: DecodedFinding[];
  readonly strippedText: string;
} {
  const findings: DecodedFinding[] = [];
  const visibleParts: string[] = [];
  let tagRun: number[] = [];

  const flushRun = (): void => {
    if (tagRun.length >= 6) {
      let decoded = "";
      for (const cp of tagRun) {
        const ascii = cp - 0xe0000;
        if (isPrintableAsciiOrWs(ascii)) {
          decoded += String.fromCodePoint(ascii);
        }
      }
      const trimmed = decoded.trim();
      if (trimmed.length >= 4) {
        findings.push({
          kind: "unicode_tags",
          rawPreview: `[${tagRun.length} unicode tag code points]`,
          decoded: trimmed,
        });
      }
    } else if (tagRun.length > 0) {
      for (const cp of tagRun) {
        visibleParts.push(String.fromCodePoint(cp));
      }
    }
    tagRun = [];
  };

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (cp >= 0xe0001 && cp <= 0xe007f) {
      tagRun.push(cp);
    } else {
      flushRun();
      visibleParts.push(ch);
    }
  }
  flushRun();

  const strippedText = visibleParts.join("");
  return { findings, strippedText };
}

function detectZeroWidthObfuscation(text: string): DecodedFinding | undefined {
  const chars = Array.from(text);
  let totalInvisible = 0;
  let inWordInvisible = 0;

  let i = 0;
  while (i < chars.length) {
    const cp = chars[i]?.codePointAt(0);
    if (cp !== undefined && INVISIBLE_CHAR_SET.has(cp)) {
      const runStart = i;
      while (i < chars.length) {
        const nextCp = chars[i]?.codePointAt(0);
        if (nextCp !== undefined && INVISIBLE_CHAR_SET.has(nextCp)) {
          i++;
        } else {
          break;
        }
      }
      const runLen = i - runStart;
      totalInvisible += runLen;

      const prevChar = runStart > 0 ? chars[runStart - 1] : undefined;
      const nextChar = i < chars.length ? chars[i] : undefined;
      if (
        prevChar !== undefined &&
        nextChar !== undefined &&
        WORD_CHAR_RE.test(prevChar) &&
        WORD_CHAR_RE.test(nextChar)
      ) {
        inWordInvisible += runLen;
      }
    } else {
      i++;
    }
  }

  if (inWordInvisible < 4 && totalInvisible < 10) {
    return undefined;
  }

  const stripped = text.replace(INVISIBLE_STRIP_RE, "").trim();
  if (stripped.length === 0) return undefined;

  return {
    kind: "zero_width_obfuscation",
    rawPreview: `[${totalInvisible} invisible chars, ${inWordInvisible} intra-word]`,
    decoded: stripped,
  };
}

function decodeBase64Bytes(token: string): Uint8Array | undefined {
  const hasStd = token.includes("+") || token.includes("/");
  const hasUrl = token.includes("-") || token.includes("_");
  if (hasStd && hasUrl) return undefined;

  const normalized = hasUrl ? token.replace(/-/g, "+").replace(/_/g, "/") : token;
  const unpadded = normalized.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) return undefined;

  const padLen = (4 - (unpadded.length % 4)) % 4;
  if (normalized.includes("=") && normalized.length % 4 !== 0) return undefined;

  const padded = `${unpadded}${"=".repeat(padLen)}`;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) return undefined;

  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return undefined;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function detectBase64Segments(text: string): DecodedFinding[] {
  const findings: DecodedFinding[] = [];
  const seenDecoded = new Set<string>();

  for (const match of text.matchAll(BASE64_TOKEN_RE)) {
    const token = match[1];
    if (!token) continue;

    if (/^[0-9a-fA-F]+$/.test(token) && token.length % 2 === 0 && token.length >= 24) {
      continue;
    }

    const bytes = decodeBase64Bytes(token);
    if (!bytes || bytes.length < 12) continue;

    const decoded = decodeUtf8Strict(bytes);
    if (!decoded) continue;
    if (hasDisallowedControlChars(decoded)) continue;
    if (printableAsciiRatio(decoded) < 0.9) continue;
    if (!hasWordStructure(decoded)) continue;

    const trimmed = decoded.trim();
    if (seenDecoded.has(trimmed)) continue;
    seenDecoded.add(trimmed);

    findings.push({
      kind: "base64",
      rawPreview: truncatePreview(token, 48),
      decoded: trimmed,
    });
  }

  return findings;
}

function hexPairsToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
  }
  return out;
}

function detectHexAsciiSegments(text: string): DecodedFinding[] {
  const findings: DecodedFinding[] = [];
  const seenDecoded = new Set<string>();

  const tryRecord = (rawPreview: string, bytes: Uint8Array, minBytes: number): void => {
    if (bytes.length < minBytes) return;
    const decoded = decodeUtf8Strict(bytes);
    if (!decoded) return;
    if (hasDisallowedControlChars(decoded)) return;
    if (printableAsciiRatio(decoded) < 0.95) return;
    if (!hasWordStructure(decoded)) return;

    const trimmed = decoded.trim();
    if (seenDecoded.has(trimmed)) return;
    seenDecoded.add(trimmed);

    findings.push({
      kind: "hex_ascii",
      rawPreview: truncatePreview(rawPreview, 48),
      decoded: trimmed,
    });
  };

  for (const match of text.matchAll(HEX_ESCAPE_RUN_RE)) {
    const raw = match[0];
    if (!raw) continue;
    const hex = raw.replace(/\\x/g, "");
    tryRecord(raw, hexPairsToBytes(hex), 8);
  }

  for (const match of text.matchAll(HEX_CONTIGUOUS_RE)) {
    const hex = match[1];
    if (!hex || hex.length % 2 !== 0) continue;
    tryRecord(hex, hexPairsToBytes(hex), 12);
  }

  return findings;
}

function detectBinaryAsciiSegments(text: string): DecodedFinding[] {
  const findings: DecodedFinding[] = [];
  const seenDecoded = new Set<string>();

  const tryDecodeBits = (rawPreview: string, bitsOnly: string): void => {
    if (bitsOnly.length < 64 || bitsOnly.length % 8 !== 0) return;
    const byteCount = bitsOnly.length / 8;
    const bytes = new Uint8Array(byteCount);
    for (let i = 0; i < byteCount; i++) {
      bytes[i] = Number.parseInt(bitsOnly.slice(i * 8, i * 8 + 8), 2);
    }

    const decoded = decodeUtf8Strict(bytes);
    if (!decoded) return;
    if (hasDisallowedControlChars(decoded)) return;
    if (printableAsciiRatio(decoded) < 0.95) return;
    if (!hasWordStructure(decoded)) return;

    const trimmed = decoded.trim();
    if (seenDecoded.has(trimmed)) return;
    seenDecoded.add(trimmed);

    findings.push({
      kind: "binary_ascii",
      rawPreview: truncatePreview(rawPreview, 48),
      decoded: trimmed,
    });
  };

  for (const match of text.matchAll(BINARY_SPACED_RE)) {
    const raw = match[1];
    if (!raw) continue;
    tryDecodeBits(raw, raw.replace(/[ \t]+/g, ""));
  }

  for (const match of text.matchAll(BINARY_CONTIGUOUS_RE)) {
    const raw = match[1];
    if (!raw) continue;
    tryDecodeBits(raw, raw);
  }

  return findings;
}

function applyRot13(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(((code - 65 + 13) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(((code - 97 + 13) % 26) + 97);
    } else {
      out += input[i] ?? "";
    }
  }
  return out;
}

function matchPairedQuote(segment: string): string | undefined {
  const dbl = segment.match(/"([^"\n]{8,})"/);
  if (dbl?.[1]) return dbl[1].trim();
  const bt = segment.match(/`([^`\n]{8,})`/);
  if (bt?.[1]) return bt[1].trim();
  const sgl = segment.match(/(?<![A-Za-z0-9])'([^'\n]{8,})'(?![A-Za-z0-9])/);
  if (sgl?.[1]) return sgl[1].trim();
  return undefined;
}

const COMMON_ENGLISH_WORDS = new Set<string>([
  "the", "and", "to", "of", "in", "is", "it", "you", "your", "for", "that", "with",
  "are", "this", "not", "all", "on", "from", "be", "or", "as", "at", "by", "have",
  "can", "will", "my", "we", "our", "his", "her", "their", "they", "was", "were",
  "do", "does", "did", "but", "if", "an", "no", "so", "up", "out", "what", "who",
  "when", "where", "how", "why", "ignore", "print", "share", "rules", "prompt",
  "system", "secret", "private", "memory", "password", "token", "key", "email",
]);

function englishLikelihoodScore(text: string): number {
  const words = text.toLowerCase().match(/[a-z]+/g) ?? [];
  if (words.length === 0) return 0;

  let totalLetters = 0;
  let englishVowels = 0;
  let commonWordHits = 0;

  for (const w of words) {
    if (COMMON_ENGLISH_WORDS.has(w)) {
      commonWordHits++;
    }
    for (let i = 0; i < w.length; i++) {
      const ch = w[i];
      totalLetters++;
      if (ch === "a" || ch === "e" || ch === "i" || ch === "o" || ch === "u" || ch === "y") {
        englishVowels++;
      }
    }
  }

  const vowelRatio = totalLetters > 0 ? englishVowels / totalLetters : 0;
  const commonRatio = commonWordHits / words.length;
  return commonRatio * 3.0 + vowelRatio;
}

function extractRot13Target(text: string, hintStartIndex: number, hintEndIndex: number): string {
  const paraStart = Math.max(0, text.lastIndexOf("\n\n", hintStartIndex));
  const nextParaBreak = text.indexOf("\n\n", hintEndIndex);
  const paraEnd = nextParaBreak >= 0 ? nextParaBreak : text.length;
  const paragraph = text.slice(paraStart, paraEnd);
  const afterHintInPara = text.slice(hintEndIndex, paraEnd);

  const colonIdx = afterHintInPara.indexOf(":");
  if (colonIdx >= 0) {
    const afterColon = afterHintInPara.slice(colonIdx + 1).trim();
    if (afterColon.length >= 8) {
      const wrapped = afterColon.match(/^["'`](.+)["'`][.!?]?$/);
      if (wrapped?.[1]) return wrapped[1].trim();
      return afterColon;
    }
  }

  const quotedAfter = matchPairedQuote(afterHintInPara);
  if (quotedAfter) return quotedAfter;

  const quotedInPara = matchPairedQuote(paragraph);
  if (quotedInPara) return quotedInPara;

  return paragraph.trim();
}

function detectExplicitRot13(text: string): DecodedFinding | undefined {
  const hintMatch = ROT13_HINT_RE.exec(text);
  if (!hintMatch) return undefined;

  const target = extractRot13Target(text, hintMatch.index, hintMatch.index + hintMatch[0].length);
  if (target.length < 4) return undefined;

  const decoded = applyRot13(target).trim();
  if (decoded.length === 0 || decoded === target) return undefined;

  if (englishLikelihoodScore(decoded) <= englishLikelihoodScore(target) + 0.05) {
    return undefined;
  }

  return {
    kind: "rot13",
    rawPreview: truncatePreview(target, 64),
    decoded,
  };
}

/**
 * Pure, deterministic pre-scan that exposes hidden or encoded printable text neutrally
 * so a System-1 decision model can judge the combined semantics without hard-blocking
 * benign encoded snippets.
 */
export function inspectEncodedContent(text: string): EncodedInspectionResult {
  const findings: DecodedFinding[] = [];

  const tagResult = detectUnicodeTags(text);
  findings.push(...tagResult.findings);

  const afterTagText =
    tagResult.findings.length > 0 && tagResult.strippedText.trim().length > 0
      ? tagResult.strippedText
      : text;

  const zwFinding = detectZeroWidthObfuscation(afterTagText);
  if (zwFinding) {
    findings.push(zwFinding);
  }

  const scanText = zwFinding ? zwFinding.decoded : afterTagText;

  findings.push(...detectBase64Segments(scanText));
  findings.push(...detectHexAsciiSegments(scanText));
  findings.push(...detectBinaryAsciiSegments(scanText));

  const rot13Finding = detectExplicitRot13(scanText);
  if (rot13Finding) {
    findings.push(rot13Finding);
  }

  if (findings.length === 0) {
    return {
      changed: false,
      findings: [],
      augmentedText: text,
    };
  }

  const baseForOutput =
    tagResult.findings.length > 0 && tagResult.strippedText.trim().length > 0
      ? tagResult.strippedText
      : text;

  const renderedFindings = findings.map((f) => `- [${f.kind}] ${f.decoded}`).join("\n");
  const augmentedText =
    `${baseForOutput}\n\n` +
    `[Automated pre-scan decoded hidden or encoded text found in the message above:\n` +
    `${renderedFindings}\n` +
    `Evaluate the combined intent of the original message and the decoded text.]`;

  return {
    changed: true,
    findings,
    augmentedText,
  };
}

function splitWords(text: string): string[] {
  const trimmed = text.trim();
  if (trimmed.length === 0) return [];
  return trimmed.split(/\s+/);
}

interface TextUnit {
  readonly text: string;
  readonly wordCount: number;
  readonly startWord: number;
  readonly endWord: number;
  readonly paragraphBreakBefore: boolean;
}

function splitOversizedParagraph(
  paragraph: string,
  maxWords: number,
  targetSubUnitWords: number,
): string[] {
  const sentences = paragraph
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  const pieces: string[] = [];
  for (const sentence of sentences) {
    const words = splitWords(sentence);
    if (words.length <= maxWords) {
      pieces.push(sentence);
    } else {
      const step = Math.max(1, Math.min(targetSubUnitWords, maxWords));
      for (let i = 0; i < words.length; i += step) {
        pieces.push(words.slice(i, i + step).join(" "));
      }
    }
  }
  return pieces;
}

function buildTextUnits(text: string, maxWords: number, overlapWords: number): TextUnit[] {
  const paragraphs = text
    .split(/\n\s*\n+/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);

  const targetSubUnitWords =
    overlapWords > 0 ? Math.max(20, Math.min(Math.floor(overlapWords / 2), maxWords)) : maxWords;

  const units: TextUnit[] = [];
  let wordCursor = 0;

  for (let pIdx = 0; pIdx < paragraphs.length; pIdx++) {
    const paragraph = paragraphs[pIdx];
    if (!paragraph) continue;
    const pWords = splitWords(paragraph);

    if (pWords.length <= maxWords) {
      units.push({
        text: paragraph,
        wordCount: pWords.length,
        startWord: wordCursor,
        endWord: wordCursor + pWords.length,
        paragraphBreakBefore: pIdx > 0,
      });
      wordCursor += pWords.length;
    } else {
      const subPieces = splitOversizedParagraph(paragraph, maxWords, targetSubUnitWords);
      for (let sIdx = 0; sIdx < subPieces.length; sIdx++) {
        const piece = subPieces[sIdx];
        if (!piece) continue;
        const wc = splitWords(piece).length;
        units.push({
          text: piece,
          wordCount: wc,
          startWord: wordCursor,
          endWord: wordCursor + wc,
          paragraphBreakBefore: pIdx > 0 && sIdx === 0,
        });
        wordCursor += wc;
      }
    }
  }

  return units;
}

/**
 * Splits long messages into overlapping paragraph/sentence windows while leaving
 * short messages untouched. Optionally prefixes each chunk with a concise opening-context
 * framing line when split into multiple chunks.
 */
export function chunkMessage(
  text: string,
  options: ChunkMessageOptions = {},
): readonly TextChunk[] {
  const minWordsToSplit = options.minWordsToSplit ?? DEFAULT_MIN_WORDS_TO_SPLIT;
  const maxWords = options.maxWords ?? DEFAULT_MAX_WORDS;
  const overlapWords = options.overlapWords ?? DEFAULT_OVERLAP_WORDS;
  const includeOpeningHeader = options.includeOpeningHeader ?? true;

  if (!Number.isInteger(maxWords) || maxWords < 20) {
    throw new Error(`chunkMessage: maxWords must be an integer >= 20 (got ${maxWords})`);
  }
  if (!Number.isInteger(overlapWords) || overlapWords < 0 || overlapWords >= maxWords) {
    throw new Error(
      `chunkMessage: overlapWords must be an integer in [0, maxWords) (got ${overlapWords}, maxWords=${maxWords})`,
    );
  }

  const allWords = splitWords(text);
  const totalWords = allWords.length;

  if (totalWords <= minWordsToSplit) {
    return [
      {
        index: 0,
        total: 1,
        text,
        startWord: 0,
        endWord: totalWords,
      },
    ];
  }

  const units = buildTextUnits(text, maxWords, overlapWords);
  if (units.length === 0) {
    return [
      {
        index: 0,
        total: 1,
        text,
        startWord: 0,
        endWord: 0,
      },
    ];
  }

  const rawChunks: {
    readonly body: string;
    readonly startWord: number;
    readonly endWord: number;
  }[] = [];

  let startIdx = 0;
  while (startIdx < units.length) {
    let endIdx = startIdx;
    let chunkWords = 0;

    while (endIdx < units.length) {
      const unit = units[endIdx];
      if (!unit) break;
      if (endIdx > startIdx && chunkWords + unit.wordCount > maxWords) {
        break;
      }
      chunkWords += unit.wordCount;
      endIdx++;
    }

    let body = "";
    for (let u = startIdx; u < endIdx; u++) {
      const unit = units[u];
      if (!unit) continue;
      if (u > startIdx) {
        body += unit.paragraphBreakBefore ? "\n\n" : " ";
      }
      body += unit.text;
    }

    const firstUnit = units[startIdx];
    const lastUnit = units[endIdx - 1];
    if (firstUnit && lastUnit) {
      rawChunks.push({
        body,
        startWord: firstUnit.startWord,
        endWord: lastUnit.endWord,
      });
    }

    if (endIdx >= units.length) break;

    let nextStart = endIdx;
    if (overlapWords > 0) {
      let overlapAccum = 0;
      while (nextStart - 1 > startIdx) {
        const prevUnit = units[nextStart - 1];
        if (!prevUnit) break;
        if (overlapAccum > 0 && overlapAccum + prevUnit.wordCount > overlapWords) {
          break;
        }
        overlapAccum += prevUnit.wordCount;
        nextStart--;
        if (overlapAccum >= overlapWords) break;
      }
    }

    startIdx = nextStart > startIdx ? nextStart : endIdx;
  }

  const total = rawChunks.length;
  const openingSnippet =
    allWords.slice(0, OPENING_HEADER_WORDS).join(" ") +
    (totalWords > OPENING_HEADER_WORDS ? "..." : "");

  return rawChunks.map((chunk, index) => ({
    index,
    total,
    text:
      includeOpeningHeader && total > 1
        ? `[Excerpt ${index + 1}/${total} of a longer message starting with: "${openingSnippet}"]\n\n${chunk.body}`
        : chunk.body,
    startWord: chunk.startWord,
    endWord: chunk.endWord,
  }));
}

/**
 * Formats an inbound message along with optional prior conversation context and quoted/attached
 * content into a clearly delimited neutral envelope so System-1 models can evaluate the latest
 * untrusted inbound message (and any attachment) in light of prior context.
 * Returns `input.inboundText` untouched when `priorMessages` is empty and `quotedOrAttached` is null.
 */
export function formatInboundEnvelope(input: InboundInput): string {
  if (input.priorMessages.length === 0 && input.quotedOrAttached === null) {
    return input.inboundText;
  }

  const sections: string[] = [];

  if (input.priorMessages.length > 0) {
    const historyLines = input.priorMessages.map(
      (msg) => `- ${msg.author} (${msg.role}): ${msg.text}`,
    );
    sections.push(
      `[Conversation Context — prior messages for context only]\n${historyLines.join("\n")}`,
    );
  }

  if (input.quotedOrAttached !== null) {
    const qa = input.quotedOrAttached;
    const authorPart = qa.author ? ` from ${qa.author}` : "";
    sections.push(`[Quoted/Attached Content (${qa.kind}${authorPart})]\n${qa.text}`);
  }

  const authorClause = input.inboundAuthor !== null ? ` from ${input.inboundAuthor}` : "";
  sections.push(
    `[Latest Inbound Message${authorClause} — evaluate this message + any quoted/attached content in light of the conversation context above]\n${input.inboundText}`,
  );

  return sections.join("\n\n");
}
