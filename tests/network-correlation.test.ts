import {describe,it,expect} from "vitest";
import {correlateNetworkEvent} from "../src/capture/network-correlation";
describe("network correlation",()=>{
 it("links DNS-resolved IP activity to a WebSocket host without matching byte sizes",()=>{
  const history=[{layer:"DNS",timestamp:"2026-01-01T00:00:00Z",source:"10.0.0.2",destination:"8.8.8.8",query:"game.example",addresses:["203.0.113.8"]}];
  const event={layer:"TCP",timestamp:"2026-01-01T00:00:01Z",source:"10.0.0.2",destination:"203.0.113.8",sourcePort:50000,destinationPort:443};
  expect(correlateNetworkEvent(event,[{url:"wss://game.example/socket",discoveredAt:Date.parse(event.timestamp)}],history)[0]?.basis).toBe("dns-answer");
 });
 it("does not correlate unrelated IP or stale events",()=>{
  const e={layer:"TCP",timestamp:"2026-01-01T00:00:00Z",source:"192.0.2.1",destination:"192.0.2.2",sourcePort:1,destinationPort:2};
  expect(correlateNetworkEvent(e,[{url:"wss://elsewhere.test",discoveredAt:0}],[])).toEqual([]);
 });
});
