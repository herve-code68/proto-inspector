import { describe, expect, it } from "vitest";
import type { FrameMetadata } from "../src/shared/model";
import { compareFrames } from "../src/capture/compare-frames";

function frame(id: string, timestamp: number, size = 59): FrameMetadata {
  return {
    id, connectionId: "conn", direction: "receive", kind: "binary", timestamp,
    size, opcode: 2, protobufLike: true, decodeStatus: "not-attempted",
    wireSummary: [{ fieldNumber: 1, wireType: 0, wireTypeName: "varint" }],
  };
}

describe("read-only session frame comparison", () => {
  it("pairs matching frames and reports the delay of session B", () => {
    const pairs = compareFrames([frame("a1", 100)], [frame("b1", 425)]);
    expect(pairs).toHaveLength(1);
    expect(pairs[0]?.deltaMs).toBe(325);
  });

  it("does not pair frames with different direction or wire shape", () => {
    const other = { ...frame("b1", 425), direction: "send" as const };
    expect(compareFrames([frame("a1", 100)], [other])).toHaveLength(0);
  });
});
