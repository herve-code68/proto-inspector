import { describe, expect, it } from "vitest";
import { classifyStakeText } from "../src/panel/page-signals";

describe("Aviator page signal from the user's examples", () => {
  it("recognizes the green Bet control as no wager selected", () => {
    const signal = classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", [
      { label: "Bet 100 RWF", color: "rgb(0, 200, 0)" },
    ]);
    expect(signal.kind).toBe("possible-none");
  });

  it("recognizes the red Cancel / Waiting control as pending", () => {
    const signal = classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", [
      { label: "Cancel Waiting for next round", color: "rgb(240, 0, 0)" },
    ]);
    expect(signal.kind).toBe("possible-pending");
  });

  it("recognizes the orange Cash Out amount as an active wager signal", () => {
    const signal = classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", [
      { label: "Cash Out 164 RWF", color: "rgb(238, 120, 0)" },
    ]);
    expect(signal.kind).toBe("possible-active");
  });

  it("uses a visible enabled Cash Out label even when the theme is not orange", () => {
    const signal = classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", [
      { label: "Bet 1.00 USD", color: "rgb(0, 200, 0)" },
      { label: "Cash Out 1.60 USD", color: "rgb(208, 114, 17)" },
    ]);
    expect(signal.kind).toBe("possible-active");
    expect(signal.evidence).toContain("Cash Out 1.60 USD");
  });

  it("does not treat a disabled Cash Out control as an active wager", () => {
    const signal = classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", [
      { label: "Cash Out", color: "rgb(0, 0, 0)", disabled: true },
      { label: "Bet 1.00 USD", color: "rgb(0, 200, 0)" },
    ]);
    expect(signal.kind).toBe("possible-none");
  });

  it("distinguishes an explicit cash-out result from an available Cash Out button", () => {
    const signal = classifyStakeText(
      "Aviator",
      "https://example.test/aviator",
      "Aviator Cashed out 164 RWF",
      [{ label: "Bet 100 RWF", color: "rgb(0, 200, 0)" }],
    );
    expect(signal.kind).toBe("possible-cashed-out");
    expect(signal.evidence?.toLowerCase()).toContain("cashed out");
  });

  it("stays unclear when the page exposes none of those cues", () => {
    expect(classifyStakeText("Aviator", "https://example.test/aviator", "Aviator", []).kind).toBe("unclear");
  });
});
