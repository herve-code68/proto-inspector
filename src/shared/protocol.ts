/** Message contracts between the DevTools panel and the background worker. */

import type { ConnectionInfo, FrameMetadata } from "./model";

export type CaptureMode = "cdp" | "page-hook";

export type CaptureErrorCode =
  | "attach-failed"
  | "attach-conflict"
  | "restricted"
  | "detached"
  | "tab-gone"
  | "network-enable-failed"
  | "unknown";

export interface CaptureStatus {
  readonly mode: CaptureMode;
  readonly attached: boolean;
  readonly tabId: number | null;
  readonly paused: boolean;
  readonly error: string | null;
  readonly errorCode: CaptureErrorCode | null;
  readonly framesRetained: number;
  readonly framesDropped: number;
  readonly retentionLimit: number;
  readonly pageHookActive: boolean;
}

/** Message the panel sends to the worker. */
export type PanelRequest =
  | { readonly type: "panel-hello"; readonly tabId: number }
  | { readonly type: "start-capture"; readonly mode: CaptureMode; readonly allowAutoActions?: boolean }
  | { readonly type: "stop-capture" }
  | { readonly type: "pause-capture"; readonly paused: boolean }
  | { readonly type: "clear-capture" }
  | { readonly type: "set-retention"; readonly limit: number }
  | { readonly type: "request-status" }
  | { readonly type: "request-snapshot" }
  | { readonly type: "click-page-control"; readonly sessionId: string | null; readonly executionContextId: number; readonly index: number }
  | { readonly type: "request-frame"; readonly id: string };

export interface StatusResponse {
  readonly type: "status";
  readonly status: CaptureStatus;
}

export interface ConnectionRecord {
  readonly connection: ConnectionInfo;
  readonly sent: number;
  readonly received: number;
}

export interface SnapshotResponse {
  readonly type: "snapshot";
  readonly status: CaptureStatus;
  readonly connections: readonly ConnectionRecord[];
  readonly frames: readonly FrameMetadata[];
}

export interface FramePayloadResponse {
  readonly type: "frame-payload";
  readonly id: string;
  /** Standard Base64 of the exact captured bytes; the source of truth. */
  readonly base64: string;
  /** Valid UTF-8 text when the frame is text, otherwise null. */
  readonly text: string | null;
}

export interface NetworkLayerEvent {
  readonly layer: string;
  readonly timestamp: string;
  readonly direction: string;
  readonly source: string;
  readonly destination: string;
  readonly protocol: string;
  readonly length: number;
  readonly sourcePort?: number;
  readonly destinationPort?: number;
  readonly flags?: string;
  readonly tlsVersion?: string;
  readonly query?: string;
  readonly addresses?: string[];
  readonly tcpConnectionId?: string;
  readonly tcpSequence?: number;
  readonly tcpAcknowledgment?: number;
  readonly tcpPayloadLength?: number;
  readonly tcpMappedBytes?: number;
  readonly ipPacketLength?: number;
  readonly tcpStreamOffset?: number;
  readonly tcpRetransmission?: boolean;
  readonly tcpOutOfOrder?: boolean;
  readonly tcpGapBytes?: number;
  readonly tlsRecordStart?: number;
  readonly tlsRecordEnd?: number;
  readonly tcpProvenance?: readonly { readonly sequence: number; readonly packetSequence?: number; readonly packetPayloadLength?: number; readonly start: number; readonly end: number; readonly timestamp: string; readonly source?: string; readonly destination?: string; readonly sourcePort?: number; readonly destinationPort?: number; readonly retransmission?: boolean; readonly ipPacketLength?: number }[];
  readonly webSocketPayloadHash?: string;
  readonly webSocketPayloadHex?: string;
  readonly webSocketPayloadLength?: number;
  readonly webSocketOpcode?: number;
  readonly webSocketCompressed?: boolean;
  readonly webSocketTlsRecords?: readonly { readonly start: number; readonly end: number; readonly timestamp: string; readonly version: string; readonly tcpProvenance?: readonly { readonly sequence: number; readonly packetSequence?: number; readonly packetPayloadLength?: number; readonly start: number; readonly end: number; readonly timestamp: string; readonly source?: string; readonly destination?: string; readonly sourcePort?: number; readonly destinationPort?: number; readonly ipPacketLength?: number }[] }[];
  readonly webSocketMessageId?: string;
  readonly mappedStreamStart?: number;
  readonly mappedStreamEnd?: number;
}

export type WorkerResponse =
  | StatusResponse
  | SnapshotResponse
  | FramePayloadResponse
  | { readonly type: "error"; readonly message: string };

/** Events the worker pushes to an attached panel. */
export type WorkerEvent =
  | { readonly type: "connection-added"; readonly record: ConnectionRecord }
  | { readonly type: "connection-updated"; readonly record: ConnectionRecord }
  | { readonly type: "frame-added"; readonly frame: FrameMetadata; readonly payload: FramePayloadResponse }
  | { readonly type: "page-view"; readonly capturedAt: number; readonly title: string; readonly url: string; readonly visibleText: string; readonly controls: readonly { sessionId: string | null; executionContextId: number; index: number; kind: string; label: string; value: string; color: string; disabled: boolean }[] }
  | { readonly type: "network-layer-event"; readonly event: NetworkLayerEvent }
  | { readonly type: "native-monitor-status"; readonly tlsDecryptionReady: boolean }
  | { readonly type: "page-screen-frame"; readonly dataUrl: string; readonly capturedAt: number }
  | { readonly type: "page-action-status"; readonly capturedAt: number; readonly frameCount: number; readonly socketCount: number; readonly topLevelSocketCount: number; readonly embeddedSocketCount: number; readonly latestOrigin: string | null; readonly latestFrameIsTop: boolean | null }
  | { readonly type: "rule-observation"; readonly capturedAt: number; readonly frameId: string; readonly direction: "send" | "receive"; readonly size: number; readonly pageSignal: string; readonly pageEvidence: string | null; readonly pageStateAgeMs: number | null; readonly actionLabel: string | null; readonly actionStartedAt: number | null; readonly actionCompletedAt: number | null; readonly actionDurationMs: number | null; readonly clickTargetFound: boolean | null; readonly decisionLatencyMs: number; readonly outcome: "ignored" | "unknown" | "suppressed" | "triggered" | "action-skipped"; readonly reason: string }
  | { readonly type: "frames-cleared" }
  | { readonly type: "status-changed"; readonly status: CaptureStatus }
  | { readonly type: "capture-reset" };

export const PORT_NAME = "proto-inspector";

/**
 * Port names carry the inspected tab id: `proto-inspector:<tabId>`.
 * Keeping it in the name lets the worker detect a reused/closed port without a
 * separate handshake round trip.
 */
export function portNameForTab(tabId: number): string {
  return `${PORT_NAME}:${tabId}`;
}

export function tabIdFromPortName(name: string): number | null {
  const match = /^proto-inspector:(\d+)$/.exec(name);
  return match?.[1] ? Number(match[1]) : null;
}
