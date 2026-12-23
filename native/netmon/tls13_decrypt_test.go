package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"testing"
)

func handshakeRecord(kind byte, body []byte) []byte {
	handshake := []byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{22, 3, 3, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func testTLS13ApplicationRecord(t *testing.T, suite uint16, secret, content []byte) []byte {
	t.Helper()
	hashFunc, keyLength := sha256.New, 16
	if suite == 0x1302 {
		hashFunc, keyLength = sha512.New384, 32
	}
	if suite != 0x1301 && suite != 0x1302 {
		t.Fatalf("unsupported test suite %04x", suite)
	}
	var newHash func() hash.Hash = hashFunc
	key := hkdfExpandLabel(secret, "key", keyLength, newHash)
	iv := hkdfExpandLabel(secret, "iv", 12, newHash)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain := append(append([]byte(nil), content...), 23)
	length := len(plain) + aead.Overhead()
	header := []byte{23, 3, 3, byte(length >> 8), byte(length)}
	var seq [8]byte
	nonce := append([]byte(nil), iv...)
	for i := range seq {
		nonce[len(nonce)-len(seq)+i] ^= seq[i]
	}
	return append(header, aead.Seal(nil, nonce, plain, header)...)
}

func TestTLS13DecryptsAndMapsWebSocketFrameToTLSAndTCP(t *testing.T) {
	for _, suite := range []uint16{0x1301, 0x1302} {
		t.Run(fmt.Sprintf("suite-%04x", suite), func(t *testing.T) {
			keys := NewTLSKeyLog()
			decryptor := NewTLS13Decryptor(keys)
			random := make([]byte, 32)
			for i := range random {
				random[i] = byte(i + 1)
			}
			clientHello := append([]byte{3, 3}, random...)
			if got := decryptor.ProcessRecord(Event{TCPConnectionID: "flow#1", Direction: "outbound", tlsRecord: handshakeRecord(1, clientHello)}); len(got) != 0 {
				t.Fatal(got)
			}
			serverHello := make([]byte, 38)
			serverHello[34] = 0
			binary.BigEndian.PutUint16(serverHello[35:37], suite)
			if got := decryptor.ProcessRecord(Event{TCPConnectionID: "flow#1", Direction: "inbound", tlsRecord: handshakeRecord(2, serverHello)}); len(got) != 0 {
				t.Fatal(got)
			}

			secretLength := 32
			if suite == 0x1302 {
				secretLength = 48
			}
			secret := make([]byte, secretLength)
			for i := range secret {
				secret[i] = byte(0xa0 + i)
			}
			wsPayload := make([]byte, 76)
			for i := range wsPayload {
				wsPayload[i] = byte(i * 3)
			}
			plain := append([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), 0x82, 76)
			plain = append(plain, wsPayload...)
			raw := testTLS13ApplicationRecord(t, suite, secret, plain)
			provenance := []SegmentProvenance{{Sequence: 501, PacketSequence: 500, Start: 1000, End: 1000 + int64(len(raw)), Timestamp: "2026-01-01T00:00:01Z", Source: "198.51.100.8", Destination: "192.0.2.1", SourcePort: 443, DestinationPort: 50000, IPPacketLength: 160}}
			start, end := int64(1000), int64(1000+len(raw))
			record := Event{Layer: "TLS", Timestamp: "2026-01-01T00:00:01Z", Direction: "inbound", Source: "198.51.100.8", Destination: "192.0.2.1", SourcePort: 443, DestinationPort: 50000, TLSVersion: "3.3", TCPConnectionID: "flow#1", TLSRecordStart: &start, TLSRecordEnd: &end, TCPProvenance: provenance, tlsRecord: raw}
			if got := decryptor.ProcessRecord(record); len(got) != 0 {
				t.Fatalf("record should wait for its key: %#v", got)
			}
			keys.AddLine(fmt.Sprintf("SERVER_TRAFFIC_SECRET_0 %s %s", hex.EncodeToString(random), hex.EncodeToString(secret)))
			frames := decryptor.DrainPending()
			if len(frames) != 1 {
				t.Fatalf("expected one decrypted WebSocket frame, got %#v", frames)
			}
			frame := frames[0]
			want := sha256.Sum256(wsPayload)
			if frame.Layer != "WebSocket" || frame.WebSocketPayloadLength != 76 || frame.WebSocketPayloadHash != hex.EncodeToString(want[:]) {
				t.Fatalf("unexpected WebSocket fingerprint: %#v", frame)
			}
			if len(frame.WebSocketTLSRecords) != 1 || frame.WebSocketTLSRecords[0].Start != start || len(frame.TCPProvenance) != 1 || frame.TCPProvenance[0].PacketSequence != 500 || frame.TCPProvenance[0].IPPacketLength != 160 {
				t.Fatalf("missing TLS/TCP carrier mapping: %#v", frame)
			}
			serialized, err := json.Marshal(frame)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(serialized, wsPayload) || bytes.Contains(serialized, secret) || bytes.Contains(serialized, []byte(`"payload"`)) {
				t.Fatal("decrypted payload or TLS secret leaked into emitted event")
			}
		})
	}
}
