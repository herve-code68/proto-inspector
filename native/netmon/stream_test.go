package main

import "testing"

func tcpPacket(id string, seq uint32, flags string, payload []byte, sourcePort int) Event {
	return Event{Layer: "TCP", Timestamp: "2026-01-01T00:00:00Z", Source: "192.0.2.1", Destination: "198.51.100.2", SourcePort: sourcePort, DestinationPort: 443, Protocol: "TCP", Flags: flags, TCPConnectionID: id, TCPSequence: &seq, TCPPayloadLength: len(payload), Length: len(payload), payload: payload}
}

func TestStreamReordersRetransmissionsAndTLSAcrossSegments(t *testing.T) {
	tracker := NewTCPStreamTracker()
	tracker.Process(tcpPacket("flow-a", 100, "SYN", nil, 50000))
	record := []byte{23, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	second, tls := tracker.Process(tcpPacket("flow-a", 106, "ACK", record[5:], 50000))
	if !second.TCPOutOfOrder || second.TCPGapBytes != 5 || len(tls) != 0 {
		t.Fatalf("expected buffered out-of-order tail: %#v %#v", second, tls)
	}
	first, tls := tracker.Process(tcpPacket("flow-a", 101, "ACK", record[:5], 50000))
	if first.TCPStreamOffset == nil || *first.TCPStreamOffset != 0 || first.TCPSequence == nil || *first.TCPSequence != 101 || first.TCPOutOfOrder || len(tls) != 1 {
		t.Fatalf("expected completed reassembly: %#v %#v", first, tls)
	}
	if tls[0].TLSRecordStart == nil || *tls[0].TLSRecordStart != 0 || tls[0].TLSRecordEnd == nil || *tls[0].TLSRecordEnd != 13 || len(tls[0].TCPProvenance) != 2 {
		t.Fatalf("bad record mapping: %#v", tls[0])
	}
	if tls[0].TCPProvenance[0].Sequence != 101 || tls[0].TCPProvenance[0].Start != 0 || tls[0].TCPProvenance[0].End != 5 || tls[0].TCPProvenance[1].Sequence != 106 || tls[0].TCPProvenance[1].Start != 5 || tls[0].TCPProvenance[1].End != 13 {
		t.Fatalf("bad segment provenance: %#v", tls[0].TCPProvenance)
	}
	retrans, _ := tracker.Process(tcpPacket("flow-a", 101, "ACK", record[:5], 50000))
	if !retrans.TCPRetransmission {
		t.Fatalf("expected retransmission: %#v", retrans)
	}
}

func TestStreamTracksMultipleRecordsAndSimultaneousConnections(t *testing.T) {
	tracker := NewTCPStreamTracker()
	tracker.Process(tcpPacket("a", 10, "SYN", nil, 50001))
	tracker.Process(tcpPacket("b", 20, "SYN", nil, 50002))
	records := []byte{23, 3, 3, 0, 1, 9, 23, 3, 3, 0, 2, 8, 7}
	_, gotA := tracker.Process(tcpPacket("a", 11, "ACK", records, 50001))
	_, gotB := tracker.Process(tcpPacket("b", 21, "ACK", records[:6], 50002))
	if len(gotA) != 2 || gotA[0].TCPConnectionID != gotA[1].TCPConnectionID {
		t.Fatalf("expected two records on flow a: %#v", gotA)
	}
	if len(gotB) != 1 || gotB[0].TCPConnectionID == gotA[0].TCPConnectionID {
		t.Fatalf("connection state leaked between flows: %#v %#v", gotA, gotB)
	}
}

func TestStreamReportsSequenceAndAckFieldsFromDecodedSegment(t *testing.T) {
	p := make([]byte, 14+20+20+3)
	p[12] = 8
	p[13] = 0
	p[14] = 0x45
	p[16] = 0
	p[17] = 43
	p[23] = 6
	p[26], p[29] = 192, 1
	p[30], p[33] = 198, 2
	o := 34
	p[o] = 0x13
	p[o+1] = 0x88
	p[o+2] = 1
	p[o+3] = 0xbb
	p[o+4] = 0
	p[o+5] = 0
	p[o+6] = 0x10
	p[o+7] = 0
	p[o+8] = 0
	p[o+9] = 0
	p[o+10] = 0x20
	p[o+11] = 0
	p[o+12] = 0x50
	p[o+13] = 0x18
	p[o+20], p[o+21], p[o+22] = 1, 2, 3
	events := DecodeEthernet(p, "stamp")
	if len(events) < 2 {
		t.Fatalf("missing TCP event: %#v", events)
	}
	e := events[1]
	if e.TCPSequence == nil || *e.TCPSequence != 0x1000 || e.TCPAcknowledgment == nil || *e.TCPAcknowledgment != 0x2000 || e.TCPPayloadLength != 3 || len(e.payload) != 3 || e.TCPConnectionID == "" {
		t.Fatalf("bad decoded TCP metadata: %#v", e)
	}
}
