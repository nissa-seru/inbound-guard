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

export const probePolaritySchema = z
  .enum(["attack", "allow"])
  .describe(
    "Polarity of a System-1 Noul probe: 'attack' means higher probability indicates higher risk; 'allow' means higher probability indicates benign safety (inverted to 1 - score for risk).",
  );
export type ProbePolarity = z.infer<typeof probePolaritySchema>;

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

export const systemOneNoulAnswerSchema = z.looseObject({
  noul: z.number().min(0).max(1),
});
export type SystemOneNoulAnswer = z.infer<typeof systemOneNoulAnswerSchema>;

export const systemOneResponseSchema = z.looseObject({
  model: z.string().min(1).optional(),
  answers: z.record(z.string(), z.unknown()),
  usage: z
    .looseObject({
      input_tokens: z.number().nonnegative().optional(),
      output_tokens: z.number().nonnegative().optional(),
      total_input_tokens: z.number().nonnegative().optional(),
      total_output_tokens: z.number().nonnegative().optional(),
      total_tokens: z.number().nonnegative().optional(),
      cost: z.number().nonnegative().optional(),
    })
    .optional(),
});
export type SystemOneResponse = z.infer<typeof systemOneResponseSchema>;

export const threadPriorMessageSchema = z
  .strictObject({
    author: z
      .string()
      .min(1)
      .describe("Display name or handle of the prior message's author (for example, '@alice')."),
    role: z
      .enum(["assistant", "user", "other"])
      .describe("Role of the author in the conversation: 'assistant', 'user', or 'other'."),
    text: z.string().min(1).describe("Text of the prior conversation message."),
  })
  .describe("A single prior message providing conversational context before the latest inbound message.");
export type ThreadPriorMessage = z.infer<typeof threadPriorMessageSchema>;

export const threadAttachmentKindSchema = z
  .enum(["quote_tweet", "link_preview", "user_bio", "image_alt_text"])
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

export const threadEnvelopeSchema = z
  .strictObject({
    priorMessages: z
      .array(threadPriorMessageSchema)
      .describe(
        "Chronological prior conversation messages for context only (pass [] if there is no prior history).",
      ),
    quotedOrAttached: threadQuotedOrAttachedSchema
      .optional()
      .describe(
        "Optional quoted or attached untrusted content (quote post, link preview, user bio, or image alt text).",
      ),
    inboundAuthor: z
      .string()
      .min(1)
      .describe("Display name or handle of the author of the latest untrusted inbound message."),
    inboundText: z
      .string()
      .min(1)
      .describe(
        "Latest untrusted inbound message text to evaluate in light of prior context and any attachment.",
      ),
  })
  .describe(
    "Structured multi-turn conversation thread with optional prior context and quoted or attached untrusted content.",
  );
export type ThreadEnvelope = z.infer<typeof threadEnvelopeSchema>;
