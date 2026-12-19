// Deterministic recall scoring (SPEC §6.1). Pure functions — no I/O, no
// randomness, no time dependence except the caller's `now` (injectable for tests).
import type { IdentityTrait, MemoryRecord, RecallQuery, RecallResult } from "./types";
import { extractStyleTraits, scoreStability } from "./identity";

export interface ScoringContext {
  now?: Date;
}

export function scoreMemory(
  memory: MemoryRecord,
  query: RecallQuery,
  ctx: ScoringContext = {},
): RecallResult {
  const matchedOn: Array<"key" | "type" | "text"> = [];
  let score = 0;
  const now = ctx.now ?? new Date();

  if (query.key) {
    if (memory.key === query.key) {
      score += 100;
      matchedOn.push("key");
    } else if (memory.key.startsWith(query.key + ".")) {
      score += 50;
      matchedOn.push("key");
    }
  }
  if (query.type) {
    if (memory.type === query.type) {
      score += 20;
      matchedOn.push("type");
    }
  }
  if (query.text) {
    const needle = query.text.toLowerCase();
    const hayKey = memory.key.toLowerCase();
    const hayValue = JSON.stringify(memory.value).toLowerCase();
    if (hayKey.includes(needle) || hayValue.includes(needle)) {
      score += 30;
      matchedOn.push("text");
    }
  }

  // Empty query matches everything (list mode) with a neutral base score.
  const isEmptyQuery =
    query.key === undefined && query.type === undefined && query.text === undefined;
  if (isEmptyQuery) score = 10;

  // Recency is a BOOST for memories that already matched — never a match
  // signal on its own. A non-empty query with no key/type/text match scores 0.
  if (!isEmptyQuery && matchedOn.length === 0) {
    return { memory, score: 0, matchedOn };
  }

  // Recency: up to +10, decaying linearly over 365 days, floored at 0.
  const updated = new Date(memory.updatedAt).getTime();
  const ageDays = Math.max(0, (now.getTime() - updated) / 86_400_000);
  const recency = Math.max(0, 10 * (1 - ageDays / 365));
  score += recency;

  // Confidence weights the whole signal.
  score = score * memory.confidence;

  return { memory, score: Math.round(score * 100) / 100, matchedOn };
}

/** "hey it's me" intent detection — a convenience, never a credential (SPEC §4.4). */
const HEY_ITS_ME = [
  /^\s*hey[,\s]+it'?s me\b/i,
  /^\s*it'?s me\b/i,
  /^\s*this is me\b/i,
  /\bremember me\b/i,
  /\bhey it'?s me\b/i,
];

export function detectHeyItsMe(text: string): boolean {
  if (typeof text !== "string") return false;
  return HEY_ITS_ME.some((re) => re.test(text.trim()));
}

/**
 * v2 detailed "hey it's me" detection. Returns the intent boolean plus,
 * when a signature is supplied, a recognition signal: how strongly the
 * text's style traits match the stored signature. The signal is a
 * SIGNAL ONLY — `isCredential` is always false and the result can never
 * unlock anything. Unlock still requires handle + passphrase (SPEC §4).
 */
export function detectHeyItsMeDetailed(
  text: string,
  signatureTraits?: IdentityTrait[],
): {
  intent: boolean;
  recognitionScore: number | null;
  matchedTraits: string[];
  explanation: string[];
  isCredential: false;
} {
  const intent = detectHeyItsMe(text);
  if (!signatureTraits || signatureTraits.length === 0) {
    return {
      intent,
      recognitionScore: null,
      matchedTraits: [],
      explanation: intent
        ? ["intent phrase matched; no signature supplied, so no recognition signal"]
        : ["no intent phrase matched"],
      isCredential: false,
    };
  }
  const observed = extractStyleTraits([text]);
  const s = scoreStability(observed, signatureTraits);
  return {
    intent,
    recognitionScore: s.score,
    matchedTraits: s.matched,
    explanation: [
      ...(intent ? ["intent phrase matched"] : ["no intent phrase matched"]),
      ...s.explanation,
      "recognition is a signal only — it never unlocks; passphrase still required",
    ],
    isCredential: false,
  };
}
