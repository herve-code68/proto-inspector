package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const maxStreamWindow = 1 << 20
const maxTrackedFlows = 512

type SegmentProvenance struct {
	Sequence            uint32 `json:"sequence"`
	PacketSequence      uint32 `json:"packetSequence"`
	IPPacketLength      int    `json:"ipPacketLength,omitempty"`
	PacketPayloadLength int    `json:"packetPayloadLength,omitempty"`
	Start               int64  `json:"start"`
	End                 int64  `json:"end"`
	Timestamp           string `json:"timestamp"`
	Source              string `json:"source"`
	Destination         string `json:"destination"`
	SourcePort          int    `json:"sourcePort"`
	DestinationPort     int    `json:"destinationPort"`
	Retransmission      bool   `json:"retransmission,omitempty"`
}

type streamDirection struct {
	initialized bool
	base        uint32
	contiguous  int64
	bytes       map[int64]byte
	provenance  []SegmentProvenance
	tlsCursor   int64
}

type trackedFlow struct {
	id         string
	streams    map[string]*streamDirection
	initialSyn map[string]uint32
	closed     bool
	lastSeen   string
}

// TCPStreamTracker reorders TCP data independently per 4-tuple and direction.
// It retains only a bounded unparsed stream window and metadata provenance.
type TCPStreamTracker struct {
	flows          map[string]*trackedFlow
	nextGeneration uint64
	tlsDecryptor   *TLS13Decryptor
}

func NewTCPStreamTracker() *TCPStreamTracker {
	return &TCPStreamTracker{flows: map[string]*trackedFlow{}}
}

func (t *TCPStreamTracker) SetTLSDecryptor(decryptor *TLS13Decryptor) {
	t.tlsDecryptor = decryptor
}

func (t *TCPStreamTracker) DrainTLS() []Event {
	if t == nil || t.tlsDecryptor == nil {
		return nil
	}
	return t.tlsDecryptor.DrainPending()
}

// ProcessPacketEvents assigns the generation-aware TCP flow ID to its matching
// IP observation and emits TLS records reconstructed from the TCP stream.
func ProcessPacketEvents(events []Event, streams *TCPStreamTracker) []Event {
	processed := make([]Event, 0, len(events))
	var tlsEvents []Event
	for _, event := range events {
		if event.Layer == "TLS" {
			// Raw per-segment guesses are replaced by reassembled TLS records.
			continue
		}
		if event.Layer == "TCP" {
			var records []Event
			event, records = streams.Process(event)
			tlsEvents = append(tlsEvents, records...)
			for i := range processed {
				ip := &processed[i]
				if ip.Layer == "IP" && ip.Protocol == "TCP" && ip.Source == event.Source && ip.Destination == event.Destination && ip.SourcePort == event.SourcePort && ip.DestinationPort == event.DestinationPort {
					ip.TCPConnectionID = event.TCPConnectionID
				}
			}
		}
		processed = append(processed, event)
	}
	return append(processed, tlsEvents...)
}

func tcpFlowID(src string, sp int, dst string, dp int) string {
	a := fmt.Sprintf("%s:%d", src, sp)
	b := fmt.Sprintf("%s:%d", dst, dp)
	if a > b {
		a, b = b, a
	}
	return a + "|" + b
}

func (t *TCPStreamTracker) Process(packet Event) (Event, []Event) {
	if packet.Layer != "TCP" {
		return packet, nil
	}
	flowKey := packet.TCPConnectionID
	dirKey := fmt.Sprintf("%s:%d>%s:%d", packet.Source, packet.SourcePort, packet.Destination, packet.DestinationPort)
	flow := t.flows[flowKey]
	isSyn := strings.Contains(packet.Flags, "SYN") && !strings.Contains(packet.Flags, "ACK")
	if flow == nil || (isSyn && (flow.closed || (flow.initialSyn[dirKey] != 0 && flow.initialSyn[dirKey] != sequenceOf(packet)))) {
		if flow == nil && len(t.flows) >= maxTrackedFlows {
			t.evictOldestFlow()
		}
		t.nextGeneration++
		flow = &trackedFlow{id: fmt.Sprintf("%s#%d", flowKey, t.nextGeneration), streams: map[string]*streamDirection{}, initialSyn: map[string]uint32{}}
		t.flows[flowKey] = flow
	}
	flow.lastSeen = packet.Timestamp
	if isSyn {
		flow.initialSyn[dirKey] = sequenceOf(packet)
	}
	packet.TCPConnectionID = flow.id
	if strings.Contains(packet.Flags, "FIN") || strings.Contains(packet.Flags, "RST") {
		flow.closed = true
	}
	stream := flow.streams[dirKey]
	if stream == nil {
		stream = &streamDirection{bytes: map[int64]byte{}}
		flow.streams[dirKey] = stream
	}
	packetSequence := sequenceOf(packet)
	seq := packetSequence
	if strings.Contains(packet.Flags, "SYN") {
		seq++
	}
	if !stream.initialized {
		stream.initialized = true
		stream.base = seq
		stream.contiguous = 0
	}
	offset := int64(int32(seq - stream.base))
	packet.TCPStreamOffset = &offset
	packet.TCPOutOfOrder = len(packet.payload) > 0 && offset > stream.contiguous
	if packet.TCPOutOfOrder {
		packet.TCPGapBytes = int(offset - stream.contiguous)
	}
	seen := false
	newBytes := 0
	for i, b := range packet.payload {
		at := offset + int64(i)
		if at < stream.tlsCursor-64*1024 || at > stream.contiguous+maxStreamWindow {
			continue
		}
		if _, ok := stream.bytes[at]; ok {
			seen = true
			continue
		}
		stream.bytes[at] = b
		newBytes++
	}
	packet.TCPRetransmission = seen
	if len(packet.payload) > 0 {
		dataSequence := packetSequence
		if strings.Contains(packet.Flags, "SYN") {
			dataSequence++
		}
		stream.provenance = append(stream.provenance, SegmentProvenance{Sequence: dataSequence, PacketSequence: packetSequence, IPPacketLength: packet.IPPacketLength, PacketPayloadLength: len(packet.payload), Start: offset, End: offset + int64(len(packet.payload)), Timestamp: packet.Timestamp, Source: packet.Source, Destination: packet.Destination, SourcePort: packet.SourcePort, DestinationPort: packet.DestinationPort, Retransmission: seen})
	}
	for {
		if _, ok := stream.bytes[stream.contiguous]; !ok {
			break
		}
		stream.contiguous++
	}
	packet.TCPPayloadLength = len(packet.payload)
	packet.Length = len(packet.payload)
	if newBytes == 0 && len(packet.payload) > 0 {
		packet.TCPRetransmission = true
	}
	records := parseTLSStream(flow, stream, packet)
	if t.tlsDecryptor == nil {
		return packet, records
	}
	for _, record := range records {
		records = append(records, t.tlsDecryptor.ProcessRecord(record)...)
	}
	return packet, records
}

func (t *TCPStreamTracker) evictOldestFlow() {
	oldestKey, oldestAt := "", ""
	for key, flow := range t.flows {
		if oldestKey == "" || flow.lastSeen < oldestAt {
			oldestKey, oldestAt = key, flow.lastSeen
		}
	}
	if oldestKey != "" {
		delete(t.flows, oldestKey)
	}
}

func sequenceOf(packet Event) uint32 {
	if packet.TCPSequence == nil {
		return 0
	}
	return *packet.TCPSequence
}

func parseTLSStream(flow *trackedFlow, stream *streamDirection, packet Event) []Event {
	var out []Event
	for stream.tlsCursor+5 <= stream.contiguous {
		start := stream.tlsCursor
		contentType, ok0 := stream.bytes[start]
		major, ok1 := stream.bytes[start+1]
		minor, ok2 := stream.bytes[start+2]
		lo, ok3 := stream.bytes[start+3]
		hi, ok4 := stream.bytes[start+4]
		if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 {
			break
		}
		length := int(binary.BigEndian.Uint16([]byte{lo, hi}))
		if contentType < 20 || contentType > 23 || major != 3 || length > 18432 {
			stream.tlsCursor++
			continue
		}
		end := start + int64(5+length)
		if end > stream.contiguous {
			break
		}
		provenance := make([]SegmentProvenance, 0, 4)
		for _, p := range stream.provenance {
			if p.End > start && p.Start < end {
				clipped := p
				if clipped.Start < start {
					clipped.Start = start
				}
				if clipped.End > end {
					clipped.End = end
				}
				clipped.Sequence += uint32(clipped.Start - p.Start)
				provenance = append(provenance, clipped)
			}
		}
		sort.SliceStable(provenance, func(i, j int) bool { return provenance[i].Start < provenance[j].Start })
		startOffset, endOffset := start, end
		rawRecord := make([]byte, end-start)
		for offset := start; offset < end; offset++ {
			rawRecord[offset-start] = stream.bytes[offset]
		}
		out = append(out, Event{Layer: "TLS", Timestamp: packet.Timestamp, Direction: packet.Direction, Source: packet.Source, Destination: packet.Destination, Protocol: "TLS", Length: int(end - start), SourcePort: packet.SourcePort, DestinationPort: packet.DestinationPort, TLSVersion: fmt.Sprintf("%d.%d", major, minor), TCPConnectionID: flow.id, TCPStreamOffset: &startOffset, TLSRecordStart: &startOffset, TLSRecordEnd: &endOffset, TCPProvenance: provenance, tlsRecord: rawRecord})
		stream.tlsCursor = end
	}
	// Bound payload retention after parsed records while preserving the offset base.
	if stream.tlsCursor > 64*1024 {
		cut := stream.tlsCursor - 32*1024
		for k := range stream.bytes {
			if k < cut {
				delete(stream.bytes, k)
			}
		}
		kept := stream.provenance[:0]
		for _, p := range stream.provenance {
			if p.End > cut {
				kept = append(kept, p)
			}
		}
		stream.provenance = kept
	}
	return out
}
