export type ObservedPageSignal =
  | "possible-cashed-out"
  | "possible-active"
  | "possible-pending"
  | "possible-none"
  | "unclear";

export type MessageRuleOutcome = "ignored" | "unknown" | "suppressed" | "eligible";

export interface MessageRuleResult {
  readonly outcome: MessageRuleOutcome;
  readonly reason: string;
}

/** Evaluates whether a received 59-byte frame may trigger the page action. */
export function evaluate59ByteRule(
  size: number,
  direction: "send" | "receive",
  pageSignal: ObservedPageSignal,
  pageStateAgeMs: number | null,
): MessageRuleResult {
  if (direction !== "receive" || size !== 59) {
    return { outcome: "ignored", reason: "Not a received 59-byte frame." };
  }
  if (pageStateAgeMs === null || pageStateAgeMs > 1000 || pageSignal === "unclear") {
    return { outcome: "unknown", reason: "No fresh, clear page state was available." };
  }
  if (pageSignal === "possible-active") {
    return { outcome: "eligible", reason: "Fresh page state indicates a possible active wager." };
  }
  return { outcome: "suppressed", reason: `Rule suppressed for page state: ${pageSignal}.` };
}
