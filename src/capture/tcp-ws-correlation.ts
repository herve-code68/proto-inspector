import type { ConnectionInfo, FrameMetadata } from "../shared/model";

export type CorrelationStatus = "exact" | "partial" | "candidate" | "temporal" | "unavailable";

type SegmentEvidence = { readonly packetSequence?: number; readonly packetPayloadLength?: number; readonly sequence: number; readonly start: number; readonly end: number; readonly timestamp: string; readonly source?: string; readonly destination?: string; readonly sourcePort?: number; readonly destinationPort?: number; readonly ipPacketLength?: number };
type TLSRecordEvidence = { readonly start: number; readonly end: number; readonly timestamp: string; readonly version: string; readonly tcpProvenance?: readonly SegmentEvidence[] };

export interface TransportEvidence {
  readonly layer: string;
  readonly timestamp: string;
  readonly direction?: string;
  readonly source: string;
  readonly destination: string;
  readonly protocol?: string;
  readonly length?: number;
  readonly query?: string;
  readonly addresses?: readonly string[];
  readonly sourcePort?: number;
  readonly destinationPort?: number;
  readonly tcpConnectionId?: string;
  readonly tcpSequence?: number;
  readonly tcpAcknowledgment?: number;
  readonly tcpPayloadLength?: number;
  readonly tcpStreamOffset?: number;
  readonly tcpRetransmission?: boolean;
  readonly tcpOutOfOrder?: boolean;
  readonly tlsRecordStart?: number;
  readonly tlsRecordEnd?: number;
  readonly webSocketMessageId?: string;
  readonly webSocketPayloadHash?: string;
  readonly webSocketPayloadLength?: number;
  readonly webSocketCompressed?: boolean;
  readonly webSocketTlsRecords?: readonly TLSRecordEvidence[];
  readonly tcpProvenance?: readonly SegmentEvidence[];
  readonly mappedStreamStart?: number;
  readonly mappedStreamEnd?: number;
}

export interface CorrelationResult {
  readonly messageId: string;
  readonly status: CorrelationStatus;
  readonly explanation: string;
  readonly connectionId: string | null;
  readonly evidence: readonly TransportEvidence[];
  readonly exactRange: { readonly start: number; readonly end: number } | null;
}

export interface CorrelationMarker {
  readonly messageId: string;
  readonly payloadSize: number;
  readonly status: CorrelationStatus;
}

export interface CorrelationMarkerInput {
  readonly message: Pick<FrameMetadata, "id" | "size">;
  readonly result: CorrelationResult;
}

export interface CorrelationMessage extends FrameMetadata {
  readonly connectionUrl?: string | null;
  readonly remoteAddress?: string;
  readonly remotePort?: number;
  readonly preferredTcpConnectionId?: string;
  readonly webSocketPayloadHash?: string;
}

const DEFAULT_WINDOW_MS = 10_000;
const DNS_WINDOW_MS = 5 * 60_000;
const PACKET_BURST_MS = 250;

/**
 * Correlate browser-delivered WebSocket messages with independent packet evidence.
 * Byte size is never used as a packet-match key. An exact result requires a
 * SHA-256 payload match from locally decrypted TLS/WebSocket data, along with
 * direction, endpoint and timing agreement. Carrier packets come from the TLS
 * record provenance; TCP packet boundaries are not WebSocket message boundaries.
 */
export function correlateTcpToWebSocket(
  message: CorrelationMessage,
  connections: readonly ConnectionInfo[],
  events: readonly TransportEvidence[],
  windowMs = DEFAULT_WINDOW_MS,
): CorrelationResult {
  const exact = events.find((event) => event.webSocketMessageId === message.id &&
    !!event.tcpConnectionId && Number.isFinite(event.mappedStreamStart) && Number.isFinite(event.mappedStreamEnd) &&
    event.mappedStreamEnd! - event.mappedStreamStart! === message.size &&
    Date.parse(event.timestamp) <= message.timestamp);
  if (exact && exact.mappedStreamStart !== undefined && exact.mappedStreamEnd !== undefined) {
    return { messageId: message.id, status: "exact", explanation: "Explicit message-to-stream byte-range evidence is available.", connectionId: exact.tcpConnectionId ?? null, evidence: [exact], exactRange: { start: exact.mappedStreamStart, end: exact.mappedStreamEnd } };
  }

  if (message.webSocketPayloadHash) {
    const socket = connections.find((candidate) => candidate.id === message.connectionId);
    let expectedHost = "";
    try { expectedHost = new URL(socket?.url ?? message.connectionUrl ?? "").hostname.toLowerCase(); } catch { /* URL may be missing. */ }
    const expectedPort = message.remotePort || (socket?.url?.startsWith("wss:") ? 443 : 80);
    const expectedDirection = message.direction === "receive" ? "inbound" : "outbound";
    const peerAddresses = new Set<string>();
    if (message.remoteAddress) peerAddresses.add(message.remoteAddress.toLowerCase());
    if (expectedHost && /^[\da-f:.]+$/i.test(expectedHost)) peerAddresses.add(expectedHost);
    if (!peerAddresses.size && expectedHost) {
      for (const event of events) {
        const at = Date.parse(event.timestamp);
        if (event.layer === "DNS" && event.query?.toLowerCase().replace(/\.$/, "") === expectedHost.replace(/\.$/, "") && Number.isFinite(at) && at <= message.timestamp && message.timestamp - at <= DNS_WINDOW_MS) {
          for (const address of event.addresses ?? []) peerAddresses.add(address.toLowerCase());
        }
      }
    }
    const matches = events.filter((event) => {
      if (event.layer !== "WebSocket" || event.webSocketCompressed || event.webSocketPayloadHash !== message.webSocketPayloadHash) return false;
      if (event.webSocketPayloadLength !== message.size || event.direction !== expectedDirection) return false;
      const at = Date.parse(event.timestamp);
      if (!Number.isFinite(at) || Math.abs(message.timestamp - at) > 1_000) return false;
      if (expectedPort && event.sourcePort !== expectedPort && event.destinationPort !== expectedPort) return false;
      const remote = event.direction === "inbound" ? event.source : event.destination;
      if (peerAddresses.size && !peerAddresses.has(remote.toLowerCase())) return false;
      return !!event.tcpConnectionId && !!event.webSocketTlsRecords?.length && !!event.tcpProvenance?.length;
    });
    const ranked = matches.map((event) => ({ event, delta: Math.abs(message.timestamp - Date.parse(event.timestamp)) }))
      .sort((a, b) => a.delta - b.delta);
    if (ranked.length) {
      const best = ranked[0]!;
      const second = ranked[1];
      if (!peerAddresses.size) {
        return { messageId: message.id, status: "candidate", explanation: `The decrypted payload hash and timing match, but Chrome's peer IP and a matching DNS answer are unavailable, so the endpoint cannot be verified. Showing ${best.event.tcpConnectionId} as a candidate only.`, connectionId: best.event.tcpConnectionId ?? null, evidence: [best.event], exactRange: null };
      }
      if (second && second.delta - best.delta < 2) {
        return { messageId: message.id, status: "candidate", explanation: `The decrypted WebSocket payload hash matches, but multiple identical frames are equally close in time (${best.event.tcpConnectionId} and another occurrence). The carrier flow is ambiguous.`, connectionId: null, evidence: ranked.filter((item) => item.delta - best.delta < 2).map((item) => item.event), exactRange: null };
      }
      return {
        messageId: message.id,
        status: "exact",
        explanation: `Decrypted TLS yielded a WebSocket payload with the same SHA-256 and ${message.size}-byte length as Chrome's delivered frame. Direction, verified peer endpoint, and timing agree. The listed TLS records and TCP segments are the observed carriers; TCP segments are not one-to-one with WebSocket messages. ${ranked.length > 1 ? `${ranked.length} identical occurrence(s) were nearby; the closest timestamp was selected.` : ""}`.trim(),
        connectionId: best.event.tcpConnectionId!,
        evidence: [best.event],
        exactRange: null,
      };
    }
  }

  const socket = connections.find((candidate) => candidate.id === message.connectionId);
  const url = socket?.url ?? message.connectionUrl;
  let host = "";
  let expectedPort = 0;
  try {
    const parsed = new URL(url ?? "");
    host = parsed.hostname.toLowerCase();
    expectedPort = Number(parsed.port) || (parsed.protocol === "wss:" ? 443 : 80);
  } catch { /* Connection URL is unavailable. */ }
  if (message.remotePort && message.remotePort > 0) expectedPort = message.remotePort;

  const messageAt = message.timestamp;
  const expectedDirection = message.direction === "receive" ? "inbound" : "outbound";
  const candidates = events.filter((event) => {
    if (event.layer !== "TCP" && event.layer !== "TLS") return false;
    const at = Date.parse(event.timestamp);
    if (!Number.isFinite(at) || at > messageAt || messageAt - at > windowMs) return false;
    if (expectedPort && event.sourcePort !== expectedPort && event.destinationPort !== expectedPort) return false;
    if (event.direction && event.direction !== expectedDirection) return false;
    return true;
  });

  const addresses = new Set<string>();
  if (message.remoteAddress) addresses.add(message.remoteAddress.toLowerCase());
  if (host) {
    for (const event of events) {
      const dnsAt = Date.parse(event.timestamp);
      if (event.layer === "DNS" && event.query?.toLowerCase().replace(/\.$/, "") === host.replace(/\.$/, "") && Number.isFinite(dnsAt) && dnsAt <= messageAt && messageAt - dnsAt <= DNS_WINDOW_MS) {
        const answer = event.addresses ?? [];
        for (const address of answer) addresses.add(address);
      }
    }
    if (/^[\da-f:.]+$/i.test(host)) addresses.add(host);
  }
  const endpointMatched = candidates.filter((event) => addresses.has(event.source.toLowerCase()) || addresses.has(event.destination.toLowerCase()));
  const endpointFlowIds = new Set(endpointMatched.map((event) => event.tcpConnectionId).filter((id): id is string => !!id));
  const candidateEvents = endpointMatched.length ? endpointMatched : candidates;
  const flowGroups = new Map<string, TransportEvidence[]>();
  for (const event of candidateEvents) {
    if (!event.tcpConnectionId) continue;
    const group = flowGroups.get(event.tcpConnectionId) ?? [];
    group.push(event);
    flowGroups.set(event.tcpConnectionId, group);
  }
  const rankedFlows = [...flowGroups].map(([id, flowEvents]) => ({
    id,
    events: flowEvents,
    latest: Math.max(...flowEvents.map((event) => Date.parse(event.timestamp))),
  })).sort((a, b) => b.latest - a.latest);
  const selectedFlow = rankedFlows.find((flow) => flow.id === message.preferredTcpConnectionId) ?? rankedFlows[0];
  if (selectedFlow) {
    const burstStart = selectedFlow.latest - PACKET_BURST_MS;
    const evidence = selectedFlow.events.filter((event) => {
      const at = Date.parse(event.timestamp);
      return Number.isFinite(at) && at >= burstStart && at <= selectedFlow.latest;
    });
    const endpointProven = endpointFlowIds.has(selectedFlow.id);
    const unambiguousEndpointFlow = endpointFlowIds.size === 1;
    const status: CorrelationStatus = !endpointProven ? "temporal" : unambiguousEndpointFlow ? "partial" : "candidate";
    const endpointDetails = message.remoteAddress
      ? `Chrome reported peer ${message.remoteAddress}:${expectedPort}.`
      : "The host IP, port, and TCP endpoint match.";
    return {
      messageId: message.id,
      status,
      explanation: status === "partial"
        ? `${endpointDetails} The TCP flow matches; its closest ${expectedDirection} packet burst ended ${Math.max(0, messageAt - selectedFlow.latest).toFixed(1)} ms before WebSocket delivery. TLS still hides exact message byte ownership.`
        : status === "candidate"
          ? `Several flows match this server endpoint. Showing the closest inbound burst on candidate ${selectedFlow.id}, ending ${Math.max(0, messageAt - selectedFlow.latest).toFixed(1)} ms before delivery; this is not an exact byte mapping.`
          : `Showing the closest ${expectedDirection} TCP/TLS burst on ${selectedFlow.id}, ending ${Math.max(0, messageAt - selectedFlow.latest).toFixed(1)} ms before delivery. Endpoint evidence is incomplete, so this flow is only a timing candidate.`,
      connectionId: selectedFlow.id,
      evidence,
      exactRange: null,
    };
  }
  if (candidates.length) {
    return { messageId: message.id, status: "temporal", explanation: "Nearby TCP/TLS traffic is available, but no stable flow ID links it to this WebSocket message.", connectionId: null, evidence: candidates, exactRange: null };
  }
  return { messageId: message.id, status: "unavailable", explanation: "No usable TCP/TLS evidence is retained for this message.", connectionId: null, evidence: [], exactRange: null };
}

/** Parse a comma/space separated list of desired payload byte sizes. */
export function parseMessageSizes(input: string): readonly number[] {
  const sizes = input.split(/[\s,;]+/).map((value) => Number(value.trim())).filter((value) => Number.isInteger(value) && value >= 0 && value <= 16 * 1024 * 1024);
  return [...new Set(sizes)];
}

/** Attach the same visible marker to a WebSocket message and each cited packet/record. */
export function buildTransportMarkers(inputs: readonly CorrelationMarkerInput[]): ReadonlyMap<TransportEvidence, readonly CorrelationMarker[]> {
  const markers = new Map<TransportEvidence, CorrelationMarker[]>();
  for (const { message, result } of inputs) {
    if (result.status === "unavailable") continue;
    const marker = { messageId: message.id, payloadSize: message.size, status: result.status };
    for (const event of result.evidence) {
      const existing = markers.get(event) ?? [];
      if (!existing.some((item) => item.messageId === marker.messageId)) existing.push(marker);
      markers.set(event, existing);
    }
  }
  return markers;
}

export function markerLabel(marker: CorrelationMarker): string {
	return `↔ ${marker.payloadSize}B WS #${marker.messageId.slice(-4)} · ${marker.status}`;
}
