import { describe, expect, it } from "vitest";
import { evaluate59ByteRule } from "../src/capture/message-rule";

describe("59-byte message rule", () => {
  it("allows a received 59-byte frame to trigger only with a fresh active signal", () => {
    expect(evaluate59ByteRule(59, "receive", "possible-active", 8).outcome).toBe("eligible");
  });

  it("suppresses the rule when the page indicates no wager or a pending wager", () => {
    expect(evaluate59ByteRule(59, "receive", "possible-none", 8).outcome).toBe("suppressed");
    expect(evaluate59ByteRule(59, "receive", "possible-pending", 8).outcome).toBe("suppressed");
  });

  it("does not infer a decision from a stale or unclear page snapshot", () => {
    expect(evaluate59ByteRule(59, "receive", "possible-active", 1001).outcome).toBe("unknown");
    expect(evaluate59ByteRule(59, "receive", "unclear", 8).outcome).toBe("unknown");
  });

  it("ignores all other frame sizes and outbound frames", () => {
    expect(evaluate59ByteRule(59, "send", "possible-active", 8).outcome).toBe("ignored");
    expect(evaluate59ByteRule(58, "receive", "possible-active", 8).outcome).toBe("ignored");
  });
});
