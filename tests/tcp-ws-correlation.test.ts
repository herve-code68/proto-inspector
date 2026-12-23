import { describe, expect, it } from "vitest";
import { buildTransportMarkers, correlateTcpToWebSocket, markerLabel, parseMessageSizes, type TransportEvidence } from "../src/capture/tcp-ws-correlation";
import type { ConnectionInfo, FrameMetadata } from "../src/shared/model";

const baseFrame: FrameMetadata = { id:"ws-1",connectionId:"cdp-1",direction:"receive",kind:"binary",timestamp:Date.parse("2026-01-01T00:00:02Z"),size:76,opcode:2,protobufLike:false,decodeStatus:"not-attempted" };
const connection: ConnectionInfo = { id:"cdp-1",url:"wss://game.example/socket",state:"open",discoveredAt:baseFrame.timestamp-1000 };
const dns: TransportEvidence = { layer:"DNS",timestamp:"2026-01-01T00:00:00Z",source:"192.0.2.1",destination:"192.0.2.53",protocol:"DNS",length:45,query:"game.example",addresses:["198.51.100.8"] };
const tls: TransportEvidence = { layer:"TLS",timestamp:"2026-01-01T00:00:01Z",source:"192.0.2.1",destination:"198.51.100.8",sourcePort:52000,destinationPort:443,tcpConnectionId:"flow-1",tcpStreamOffset:128,tlsRecordStart:128,tlsRecordEnd:240,tcpProvenance:[{sequence:900,start:128,end:240,timestamp:"2026-01-01T00:00:01Z"}],protocol:"TLS",length:112 };

describe("TCP to WebSocket evidence correlation",()=>{
  it("labels an explicit message byte-range mapping exact",()=>{
    const mapped={...tls,webSocketMessageId:"ws-1",mappedStreamStart:140,mappedStreamEnd:216};
    const result=correlateTcpToWebSocket(baseFrame,[connection],[mapped]);
    expect(result.status).toBe("exact");expect(result.exactRange).toEqual({start:140,end:216});
  });
  it("does not treat a same-sized packet as an exact WebSocket match",()=>{
    const coincidental={...tls,length:76};
    const result=correlateTcpToWebSocket(baseFrame,[connection],[dns,coincidental]);
    expect(result.status).toBe("partial");expect(result.exactRange).toBeNull();
  });
  it("labels host, port and stream matched encrypted traffic partial, not exact",()=>{
    const result=correlateTcpToWebSocket(baseFrame,[connection],[dns,tls]);
    expect(result.status).toBe("partial");expect(result.connectionId).toBe("flow-1");expect(result.exactRange).toBeNull();
  });
  it("marks a decrypted frame exact only after its payload hash and carrier provenance agree",()=>{
    const hash = "a".repeat(64);
    const decrypted: TransportEvidence = {
      layer:"WebSocket",timestamp:"2026-01-01T00:00:01.990Z",direction:"inbound",
      source:"198.51.100.8",destination:"192.0.2.1",sourcePort:443,destinationPort:52000,
      tcpConnectionId:"flow-1",protocol:"WebSocket",length:76,webSocketPayloadHash:hash,
      webSocketPayloadLength:76,webSocketTlsRecords:[{start:128,end:240,timestamp:"2026-01-01T00:00:01.980Z",version:"TLS 1.3"}],
      tcpProvenance:[{sequence:900,packetSequence:900,start:128,end:240,timestamp:"2026-01-01T00:00:01.980Z",source:"198.51.100.8",destination:"192.0.2.1",sourcePort:443,destinationPort:52000}],
    };
    const result=correlateTcpToWebSocket({...baseFrame,webSocketPayloadHash:hash,remoteAddress:"198.51.100.8",remotePort:443},[connection],[decrypted]);
    expect(result.status).toBe("exact");expect(result.connectionId).toBe("flow-1");expect(result.evidence).toEqual([decrypted]);
    expect(result.explanation).toContain("same SHA-256");
  });
  it("keeps equally timed identical payload occurrences ambiguous",()=>{
    const hash="b".repeat(64);
    const frameEvent:TransportEvidence={layer:"WebSocket",timestamp:"2026-01-01T00:00:01.999Z",direction:"inbound",source:"198.51.100.8",destination:"192.0.2.1",sourcePort:443,destinationPort:52000,tcpConnectionId:"flow-1",protocol:"WebSocket",length:76,webSocketPayloadHash:hash,webSocketPayloadLength:76,webSocketTlsRecords:[{start:0,end:1,timestamp:"2026-01-01T00:00:01.999Z",version:"TLS 1.3"}],tcpProvenance:[{sequence:1,start:0,end:1,timestamp:"2026-01-01T00:00:01.999Z"}]};
    const other={...frameEvent,timestamp:"2026-01-01T00:00:02.001Z",tcpConnectionId:"flow-2"};
    const result=correlateTcpToWebSocket({...baseFrame,webSocketPayloadHash:hash,remoteAddress:"198.51.100.8",remotePort:443},[connection],[frameEvent,other]);
    expect(result.status).toBe("candidate");expect(result.connectionId).toBeNull();
  });
  it("uses Chrome's reported peer endpoint to automatically select the matching TCP flow",()=>{
    const wrongFlow={...tls,destination:"203.0.113.99",tcpConnectionId:"flow-wrong"};
    const result=correlateTcpToWebSocket({...baseFrame,remoteAddress:"198.51.100.8",remotePort:443},[connection],[wrongFlow,tls]);
    expect(result.status).toBe("partial");expect(result.connectionId).toBe("flow-1");
    expect(result.explanation).toContain("Chrome reported peer 198.51.100.8:443");
  });
  it("chooses the closest matching flow and keeps the result explicitly marked as a candidate",()=>{
    const older={...tls,timestamp:"2026-01-01T00:00:01.000Z",tcpConnectionId:"flow-old",direction:"inbound"};
    const closest={...tls,timestamp:"2026-01-01T00:00:01.950Z",tcpConnectionId:"flow-close",direction:"inbound"};
    const result=correlateTcpToWebSocket({...baseFrame,remoteAddress:"198.51.100.8",remotePort:443},[connection],[dns,older,closest]);
    expect(result.status).toBe("candidate");expect(result.connectionId).toBe("flow-close");
    expect(result.evidence.map((event)=>event.tcpConnectionId)).toEqual(["flow-close"]);
  });
  it("keeps a previously selected flow for later messages on the same WebSocket",()=>{
    const other={...tls,timestamp:"2026-01-01T00:00:01.990Z",tcpConnectionId:"flow-other",direction:"inbound"};
    const preferred={...tls,timestamp:"2026-01-01T00:00:01.800Z",tcpConnectionId:"flow-1",direction:"inbound"};
    const result=correlateTcpToWebSocket({...baseFrame,remoteAddress:"198.51.100.8",remotePort:443,preferredTcpConnectionId:"flow-1"},[connection],[dns,other,preferred]);
    expect(result.status).toBe("candidate");expect(result.connectionId).toBe("flow-1");
  });
  it("places the same partial marker on the WebSocket message and its TCP/TLS evidence",()=>{
    const tcp:TransportEvidence={...tls,layer:"TCP",timestamp:"2026-01-01T00:00:00.900Z",tcpSequence:880};
    const events=[dns,tcp,tls];
    const result=correlateTcpToWebSocket(baseFrame,[connection],events);
    const markers=buildTransportMarkers([{message:baseFrame,result}]);
    const tcpMarker=markers.get(tcp)?.[0];const tlsMarker=markers.get(tls)?.[0];
    expect(result.status).toBe("partial");expect(tcpMarker).toEqual(tlsMarker);
    expect(tcpMarker).toMatchObject({messageId:"ws-1",payloadSize:76,status:"partial"});
    expect(markerLabel(tcpMarker!)).toContain("76B WS");
  });
  it("labels nearby traffic without endpoint proof temporal",()=>{
    const nearby={...tls,destination:"203.0.113.99",tcpConnectionId:"unknown-flow"};
    const result=correlateTcpToWebSocket(baseFrame,[connection],[nearby]);
    expect(result.status).toBe("temporal");expect(result.exactRange).toBeNull();
  });
  it("reports unavailable with no usable evidence",()=>{
    const result=correlateTcpToWebSocket(baseFrame,[connection],[]);
    expect(result.status).toBe("unavailable");expect(result.evidence).toHaveLength(0);
  });
  it("keeps separate messages on one stream tied to explicit distinct ranges",()=>{
    const second={...baseFrame,id:"ws-2",timestamp:baseFrame.timestamp+1,size:98};
    const maps:TransportEvidence[]=[{...tls,webSocketMessageId:"ws-1",mappedStreamStart:140,mappedStreamEnd:216},{...tls,webSocketMessageId:"ws-2",mappedStreamStart:300,mappedStreamEnd:398}];
    const a=correlateTcpToWebSocket(baseFrame,[connection],maps);const b=correlateTcpToWebSocket(second,[connection],maps);
    expect(a.exactRange).toEqual({start:140,end:216});expect(b.exactRange).toEqual({start:300,end:398});
  });
  it("matches configurable 76 and 98 byte sizes without equating packet size",()=>{
    expect(parseMessageSizes("76, 98; 76")).toEqual([76,98]);
    expect(tls.length).not.toBe(baseFrame.size);
  });
});
