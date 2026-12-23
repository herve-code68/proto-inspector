import type { FrameMetadata } from "../shared/model";

export interface ComparedFrame {
  readonly a: FrameMetadata;
  readonly b: FrameMetadata;
  /** Positive means Session B observed the matching frame later. */
  readonly deltaMs: number;
}

function signature(frame: FrameMetadata): string {
  const shape = frame.wireSummary?.map((field) => `${field.fieldNumber}:${field.wireType}`).join(",") ?? "";
  return [frame.direction, frame.kind, frame.size, frame.opcode, frame.protobufLike, shape].join("|");
}

function withOccurrence(frames: readonly FrameMetadata[]): Map<string, FrameMetadata> {
  const counts = new Map<string, number>();
  const indexed = new Map<string, FrameMetadata>();
  for (const frame of [...frames].sort((a, b) => a.timestamp - b.timestamp)) {
    const key = signature(frame);
    const occurrence = counts.get(key) ?? 0;
    counts.set(key, occurrence + 1);
    indexed.set(`${key}#${occurrence}`, frame);
  }
  return indexed;
}

/** Pair same-shape frames by direction and occurrence, without reading payloads. */
export function compareFrames(aFrames: readonly FrameMetadata[], bFrames: readonly FrameMetadata[]): ComparedFrame[] {
  const a = withOccurrence(aFrames);
  const b = withOccurrence(bFrames);
  const pairs: ComparedFrame[] = [];
  for (const [key, aFrame] of a) {
    const bFrame = b.get(key);
    if (bFrame) pairs.push({ a: aFrame, b: bFrame, deltaMs: bFrame.timestamp - aFrame.timestamp });
  }
  return pairs.sort((left, right) => Math.max(left.a.timestamp, left.b.timestamp) - Math.max(right.a.timestamp, right.b.timestamp));
}
