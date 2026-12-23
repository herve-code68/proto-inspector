export interface NetworkMeta {
  readonly timestamp: string; readonly layer: string; readonly source: string; readonly destination: string;
  readonly sourcePort?: number; readonly destinationPort?: number; readonly query?: string; readonly addresses?: readonly string[];
}
export interface WsEndpoint { readonly url: string; readonly discoveredAt: number; }
export interface Correlation { readonly url: string; readonly basis: "dns-answer" | "ip-and-port"; readonly deltaMs: number; }

/** Correlate by hostname/IP/port and time only; packet and WebSocket sizes are never equated. */
export function correlateNetworkEvent(event: NetworkMeta, sockets: readonly WsEndpoint[], history: readonly NetworkMeta[], windowMs=30_000): Correlation[] {
  const t=Date.parse(event.timestamp); if(!Number.isFinite(t)) return [];
  const out:Correlation[]=[];
  for(const socket of sockets){
    let u:URL;try{u=new URL(socket.url)}catch{continue}
    const host=u.hostname.toLowerCase();const port=Number(u.port)||(u.protocol==="wss:"?443:80);
    const dns=history.find(x=>x.layer==="DNS"&&x.query?.toLowerCase()===host&&x.addresses?.some(a=>a===event.source||a===event.destination)&&Math.abs(t-Date.parse(x.timestamp))<=windowMs);
    const dnsMatch=!!dns;
    const endpoints=[event.source,event.destination];
    const portMatch=event.sourcePort===port||event.destinationPort===port;
    const ipMatch=endpoints.includes(host);
    if(dnsMatch) out.push({url:socket.url,basis:"dns-answer",deltaMs:t-socket.discoveredAt});
    else if(ipMatch&&portMatch&&Math.abs(t-socket.discoveredAt)<=windowMs) out.push({url:socket.url,basis:"ip-and-port",deltaMs:t-socket.discoveredAt});
  }
  return out;
}
