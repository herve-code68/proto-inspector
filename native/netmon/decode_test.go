package main

import "testing"

func TestDecodeIPv4TCPAndTLSMetadata(t *testing.T) {
	// Ethernet + IPv4 + TCP + a TLS application-data record header.
	p := make([]byte, 14+20+20+5+12)
	p[12] = 0x08
	p[13] = 0x00
	p[14] = 0x45
	p[16] = 0
	p[17] = 57
	p[23] = 6
	p[26], p[29] = 192, 1
	p[30], p[33] = 198, 2
	o := 34
	p[o] = 0x23
	p[o+1] = 0x28
	p[o+2] = 1
	p[o+3] = 0xbb
	p[o+12] = 0x50
	p[o+13] = 0xf8
	p[o+20] = 23
	p[o+21] = 3
	p[o+22] = 3
	p[o+23] = 0
	p[o+24] = 12
	e := ProcessPacketEvents(DecodeEthernet(p, "t"), NewTCPStreamTracker())
	if len(e) != 3 {
		t.Fatalf("got %d layers", len(e))
	}
	if e[0].Layer != "IP" || e[0].Protocol != "TCP" || e[0].Length != 57 || e[1].Layer != "TCP" || e[1].SourcePort != 9000 || e[1].DestinationPort != 443 || e[1].Flags != "CWR,ECE,URG,ACK,PSH" || e[2].Layer != "TLS" || e[2].Length != 17 {
		t.Fatalf("unexpected metadata: %#v", e)
	}
	if e[0].TCPConnectionID == "" || e[0].TCPConnectionID != e[1].TCPConnectionID {
		t.Fatalf("IP packet not linked to its TCP flow: IP=%q TCP=%q", e[0].TCPConnectionID, e[1].TCPConnectionID)
	}
}

func TestDecodeRejectsTruncatedFrames(t *testing.T) {
	if got := DecodeEthernet([]byte{1, 2, 3}, "t"); len(got) != 0 {
		t.Fatalf("unexpected event: %#v", got)
	}
}

func TestDecodeDNSQuestionAndAAnswer(t *testing.T) {
	b := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7}
	q, ips, ok := decodeDNS(b)
	if !ok || q != "www.example.com" || len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("%q %#v %v", q, ips, ok)
	}
}

func TestDecodeTCPDNSLengthPrefix(t *testing.T) {
	msg := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	frame := append([]byte{0, uint8(len(msg))}, msg...)
	q, _, ok := decodeTCPDNS(frame)
	if !ok || q != "a" {
		t.Fatalf("%q %v", q, ok)
	}
}

func TestIPv4FragmentsDoNotGuessTransport(t *testing.T) {
	p := make([]byte, 14+20+8)
	p[12] = 8
	p[13] = 0
	p[14] = 0x45
	p[16] = 0
	p[17] = 28
	p[20] = 0x20
	p[23] = 17
	p[26], p[29] = 192, 1
	p[30], p[33] = 198, 2
	e := DecodeEthernet(p, "t")
	if len(e) != 1 || e[0].Layer != "IP" {
		t.Fatalf("fragment misparsed: %#v", e)
	}
}

func TestIPv6HopByHopFindsTCP(t *testing.T) {
	p := make([]byte, 14+40+8+20)
	p[12] = 0x86
	p[13] = 0xdd
	p[14] = 0x60
	p[18] = 0
	p[19] = 28
	p[20] = 0
	p[54] = 6
	p[55] = 0
	p[62] = 0x13
	p[63] = 0x88
	p[64] = 1
	p[65] = 0xbb
	p[74] = 0x50
	p[75] = 0x02
	e := DecodeEthernet(p, "t")
	if len(e) != 2 || e[0].Protocol != "TCP" || e[1].Layer != "TCP" {
		t.Fatalf("IPv6 extension not decoded: %#v", e)
	}
}
