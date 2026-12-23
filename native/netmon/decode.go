package main

import (
	"encoding/binary"
	"net"
)

type Event struct {
	Layer                  string              `json:"layer"`
	Timestamp              string              `json:"timestamp"`
	Direction              string              `json:"direction"`
	Source                 string              `json:"source"`
	Destination            string              `json:"destination"`
	Protocol               string              `json:"protocol"`
	Length                 int                 `json:"length"`
	SourcePort             int                 `json:"sourcePort,omitempty"`
	DestinationPort        int                 `json:"destinationPort,omitempty"`
	Flags                  string              `json:"flags,omitempty"`
	TLSVersion             string              `json:"tlsVersion,omitempty"`
	Query                  string              `json:"query,omitempty"`
	Addresses              []string            `json:"addresses,omitempty"`
	TCPConnectionID        string              `json:"tcpConnectionId,omitempty"`
	TCPSequence            *uint32             `json:"tcpSequence,omitempty"`
	TCPAcknowledgment      *uint32             `json:"tcpAcknowledgment,omitempty"`
	TCPPayloadLength       int                 `json:"tcpPayloadLength,omitempty"`
	IPPacketLength         int                 `json:"ipPacketLength,omitempty"`
	TCPStreamOffset        *int64              `json:"tcpStreamOffset,omitempty"`
	TCPRetransmission      bool                `json:"tcpRetransmission,omitempty"`
	TCPOutOfOrder          bool                `json:"tcpOutOfOrder,omitempty"`
	TCPGapBytes            int                 `json:"tcpGapBytes,omitempty"`
	TLSRecordStart         *int64              `json:"tlsRecordStart,omitempty"`
	TLSRecordEnd           *int64              `json:"tlsRecordEnd,omitempty"`
	TCPProvenance          []SegmentProvenance `json:"tcpProvenance,omitempty"`
	WebSocketPayloadHash   string              `json:"webSocketPayloadHash,omitempty"`
	WebSocketPayloadHex    string              `json:"webSocketPayloadHex,omitempty"`
	WebSocketPayloadLength int                 `json:"webSocketPayloadLength,omitempty"`
	WebSocketOpcode        int                 `json:"webSocketOpcode,omitempty"`
	WebSocketCompressed    bool                `json:"webSocketCompressed,omitempty"`
	WebSocketTLSRecords    []TLSRecordRef      `json:"webSocketTlsRecords,omitempty"`
	payload                []byte
	tlsRecord              []byte
}

type TLSRecordRef struct {
	Start         int64               `json:"start"`
	End           int64               `json:"end"`
	Timestamp     string              `json:"timestamp"`
	Version       string              `json:"version"`
	TCPProvenance []SegmentProvenance `json:"tcpProvenance,omitempty"`
}

// DecodeEthernet parses packet metadata only; it never exposes transport payloads.
func DecodeEthernet(b []byte, timestamp string) []Event {
	if len(b) < 14 {
		return nil
	}
	typ := binary.BigEndian.Uint16(b[12:14])
	off := 14
	ipStart := off
	if typ == 0x8100 && len(b) >= 18 {
		typ = binary.BigEndian.Uint16(b[16:18])
		off = 18
		ipStart = off
	}
	var src, dst net.IP
	var proto byte
	ipEnd := len(b)
	fragmented := false
	switch typ {
	case 0x0800:
		if len(b) < off+20 || b[off]>>4 != 4 {
			return nil
		}
		h := int(b[off]&15) * 4
		if h < 20 || len(b) < off+h {
			return nil
		}
		src = net.IP(b[off+12 : off+16])
		dst = net.IP(b[off+16 : off+20])
		proto = b[off+9]
		fragmented = binary.BigEndian.Uint16(b[off+6:off+8])&0x3fff != 0
		total := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		if total < h {
			return nil
		}
		ipEnd = off + total
		if ipEnd > len(b) {
			ipEnd = len(b)
		}
		off += h
	case 0x86dd:
		if len(b) < off+40 || b[off]>>4 != 6 {
			return nil
		}
		src = net.IP(b[off+8 : off+24])
		dst = net.IP(b[off+24 : off+40])
		proto = b[off+6]
		ipEnd = off + 40 + int(binary.BigEndian.Uint16(b[off+4:off+6]))
		if ipEnd > len(b) {
			ipEnd = len(b)
		}
		off += 40
		for hops := 0; hops < 8; hops++ {
			if proto == 44 { // Fragment header
				if off+8 > ipEnd {
					return nil
				}
				fragmented = true
				proto = b[off]
				off += 8
				continue
			}
			if proto != 0 && proto != 43 && proto != 60 && proto != 51 {
				break
			}
			if off+2 > ipEnd {
				return nil
			}
			next := b[off]
			n := int(b[off+1])
			size := (n + 1) * 8
			if proto == 51 {
				size = (n + 2) * 4
			}
			if size < 8 || off+size > ipEnd {
				return nil
			}
			proto = next
			off += size
		}
	default:
		return nil
	}
	name := "OTHER"
	if proto == 6 {
		name = "TCP"
	}
	if proto == 17 {
		name = "UDP"
	}
	e := Event{Layer: "IP", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: name, Length: ipEnd - ipStart}
	out := []Event{e}
	if proto == 17 && !fragmented && ipEnd >= off+8 {
		sp, dp := int(binary.BigEndian.Uint16(b[off:])), int(binary.BigEndian.Uint16(b[off+2:]))
		payload := off + 8
		udpEnd := off + int(binary.BigEndian.Uint16(b[off+4:off+6]))
		if udpEnd > ipEnd {
			udpEnd = ipEnd
		}
		if udpEnd > len(b) {
			udpEnd = len(b)
		}
		if udpEnd < payload {
			return out
		}
		out = append(out, Event{Layer: "UDP", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: "UDP", Length: udpEnd - payload, SourcePort: sp, DestinationPort: dp})
		if sp == 53 || dp == 53 {
			if q, ips, ok := decodeDNS(b[payload:udpEnd]); ok {
				out = append(out, Event{Layer: "DNS", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: "DNS", Length: udpEnd - payload, SourcePort: sp, DestinationPort: dp, Query: q, Addresses: ips})
			}
		}
	}
	if proto == 6 && !fragmented && ipEnd >= off+20 {
		sh := int(b[off+12]>>4) * 4
		if sh < 20 || ipEnd < off+sh {
			return out
		}
		flags := b[off+13]
		fs := ""
		for _, f := range []struct {
			m byte
			n string
		}{{128, "CWR"}, {64, "ECE"}, {32, "URG"}, {2, "SYN"}, {16, "ACK"}, {8, "PSH"}, {4, "RST"}, {1, "FIN"}} {
			if flags&f.m != 0 {
				if fs != "" {
					fs += ","
				}
				fs += f.n
			}
		}
		sp, dp := int(binary.BigEndian.Uint16(b[off:])), int(binary.BigEndian.Uint16(b[off+2:]))
		p := off + sh
		seq := binary.BigEndian.Uint32(b[off+4 : off+8])
		ack := binary.BigEndian.Uint32(b[off+8 : off+12])
		payload := append([]byte(nil), b[p:ipEnd]...)
		flowID := tcpFlowID(src.String(), sp, dst.String(), dp)
		// Carry the TCP flow key on the IP observation too, so upper UI layers
		// can show only IP packets belonging to a selected WebSocket flow.
		out[0].TCPConnectionID = flowID
		out[0].SourcePort = sp
		out[0].DestinationPort = dp
		ipSeq := seq
		out[0].TCPSequence = &ipSeq
		out[0].TCPPayloadLength = len(payload)
		out = append(out, Event{Layer: "TCP", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: "TCP", Length: len(payload), SourcePort: sp, DestinationPort: dp, Flags: fs, TCPConnectionID: flowID, TCPSequence: &seq, TCPAcknowledgment: &ack, TCPPayloadLength: len(payload), IPPacketLength: e.Length, payload: payload})
		if sp == 53 || dp == 53 {
			if q, ips, ok := decodeTCPDNS(b[p:ipEnd]); ok {
				out = append(out, Event{Layer: "DNS", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: "DNS", Length: ipEnd - p, SourcePort: sp, DestinationPort: dp, Query: q, Addresses: ips})
			}
		}
		if sp == 443 || dp == 443 {
			for _, record := range decodeTLSRecords(b[p:ipEnd]) {
				out = append(out, Event{Layer: "TLS", Timestamp: timestamp, Source: src.String(), Destination: dst.String(), Protocol: "TLS", Length: record.length, TLSVersion: record.version})
			}
		}
	}
	return out
}

func decodeDNS(b []byte) (string, []string, bool) {
	if len(b) < 12 {
		return "", nil, false
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	if qd < 1 || qd > 32 || an > 256 {
		return "", nil, false
	}
	i := 12
	labels := []byte{}
	for steps := 0; steps < 128; steps++ {
		if i >= len(b) {
			return "", nil, false
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n&0xc0 != 0 {
			return "", nil, false
		}
		if n > 63 || i+n > len(b) {
			return "", nil, false
		}
		if len(labels) > 0 {
			labels = append(labels, '.')
		}
		labels = append(labels, b[i:i+n]...)
		i += n
	}
	if i+4 > len(b) {
		return "", nil, false
	}
	i += 4
	name := string(labels)
	ips := []string{}
	for k := 0; k < an; k++ {
		if i >= len(b) {
			return name, ips, true
		}
		if b[i]&0xc0 == 0xc0 {
			i += 2
		} else {
			for {
				if i >= len(b) {
					return name, ips, true
				}
				n := int(b[i])
				i++
				if n == 0 {
					break
				}
				if n&0xc0 != 0 || n > 63 || i+n > len(b) {
					return name, ips, true
				}
				i += n
			}
		}
		if i+10 > len(b) {
			return name, ips, true
		}
		typ := binary.BigEndian.Uint16(b[i:])
		rd := int(binary.BigEndian.Uint16(b[i+8:]))
		i += 10
		if i+rd > len(b) {
			return name, ips, true
		}
		if typ == 1 && rd == 4 {
			ips = append(ips, net.IP(b[i:i+4]).String())
		}
		if typ == 28 && rd == 16 {
			ips = append(ips, net.IP(b[i:i+16]).String())
		}
		i += rd
	}
	return name, ips, name != ""
}

type tlsRecord struct {
	length  int
	version string
}

func decodeTLSRecords(b []byte) []tlsRecord {
	var out []tlsRecord
	for len(b) >= 5 && b[0] >= 20 && b[0] <= 23 {
		n := int(binary.BigEndian.Uint16(b[3:5])) + 5
		if n > len(b) {
			break
		}
		out = append(out, tlsRecord{length: n, version: string([]byte{b[1], '.', b[2]})})
		b = b[n:]
	}
	return out
}

// DNS over TCP prefixes each DNS message with its two-byte wire length.
func decodeTCPDNS(b []byte) (string, []string, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint16(b[:2]))
	if n < 12 || n > len(b)-2 {
		return "", nil, false
	}
	return decodeDNS(b[2 : 2+n])
}
