package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// TLSKeyLog stores Chromium NSS-format traffic secrets in memory. The key file
// is read locally and its contents are never sent to the extension.
type TLSKeyLog struct {
	mu      sync.RWMutex
	secrets map[string]map[string][]byte
}

func NewTLSKeyLog() *TLSKeyLog { return &TLSKeyLog{secrets: map[string]map[string][]byte{}} }

func (k *TLSKeyLog) AddLine(line string) {
	parts := strings.Fields(line)
	if len(parts) != 3 || strings.HasPrefix(parts[0], "#") {
		return
	}
	random, err1 := hex.DecodeString(parts[1])
	secret, err2 := hex.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(random) != 32 || len(secret) == 0 {
		return
	}
	key := strings.ToLower(parts[1])
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.secrets[key] == nil {
		k.secrets[key] = map[string][]byte{}
	}
	k.secrets[key][parts[0]] = append([]byte(nil), secret...)
}

func (k *TLSKeyLog) secret(random []byte, label string) []byte {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return append([]byte(nil), k.secrets[hex.EncodeToString(random)][label]...)
}

// WatchTLSKeyLog follows Chrome's --ssl-key-log-file output. It only rereads a
// local 0600 file; the launcher removes that file when its dedicated browser exits.
func WatchTLSKeyLog(path string, keys *TLSKeyLog, done <-chan struct{}) {
	if path == "" || keys == nil {
		return
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var offset int64
	for {
		file, err := os.Open(path)
		if err == nil {
			if info, statErr := file.Stat(); statErr == nil {
				if info.Size() < offset {
					offset = 0
				}
				if info.Size() > offset {
					_, _ = file.Seek(offset, io.SeekStart)
					reader := bufio.NewReader(file)
					for {
						line, readErr := reader.ReadString('\n')
						if len(line) == 0 {
							break
						}
						if readErr == nil {
							keys.AddLine(line)
							offset += int64(len(line))
							continue
						}
						// Do not advance past an incomplete final line: Chrome may
						// still be appending it, so the next poll rereads just it.
						break
					}
				}
			}
			_ = file.Close()
		}
		select {
		case <-done:
			return
		case <-ticker.C:
		}
	}
}

type tls13DirectionState struct {
	handshakeSeq    uint64
	applicationSeq  uint64
	handshakeBuffer []byte
	websocket       *webSocketStreamParser
	pending         []Event
}

type tls13FlowState struct {
	clientRandom    []byte
	clientDirection string
	cipherSuite     uint16
	directions      map[string]*tls13DirectionState
	lastSeen        time.Time
}

const maxTLSDecryptFlows = 256
const maxPendingTLSRecordsPerDirection = 8
const maxDecryptedWebSocketFrame = 1 << 20

// TLS13Decryptor decrypts TLS 1.3 AES-GCM records using Chrome's local key log,
// then parses WebSocket frames and keeps their TLS-record/TCP-segment provenance.
// It intentionally emits payload fingerprints, not decrypted payload contents.
type TLS13Decryptor struct {
	keys  *TLSKeyLog
	flows map[string]*tls13FlowState
}

func NewTLS13Decryptor(keys *TLSKeyLog) *TLS13Decryptor {
	return &TLS13Decryptor{keys: keys, flows: map[string]*tls13FlowState{}}
}

func (d *TLS13Decryptor) ProcessRecord(record Event) []Event {
	if d == nil || d.keys == nil || len(record.tlsRecord) < 5 || record.TCPConnectionID == "" {
		return nil
	}
	flow := d.flows[record.TCPConnectionID]
	if flow == nil {
		if len(d.flows) >= maxTLSDecryptFlows {
			oldestID := ""
			var oldest time.Time
			for id, candidate := range d.flows {
				if oldestID == "" || candidate.lastSeen.Before(oldest) {
					oldestID, oldest = id, candidate.lastSeen
				}
			}
			delete(d.flows, oldestID)
		}
		flow = &tls13FlowState{directions: map[string]*tls13DirectionState{}}
		d.flows[record.TCPConnectionID] = flow
	}
	flow.lastSeen = time.Now()
	dir := flow.directions[record.Direction]
	if dir == nil {
		dir = &tls13DirectionState{websocket: &webSocketStreamParser{direction: record.Direction}}
		flow.directions[record.Direction] = dir
	}
	contentType := record.tlsRecord[0]
	fragment := record.tlsRecord[5:]
	if contentType == 22 && flow.cipherSuite == 0 {
		d.consumeHandshake(flow, dir, record.Direction, fragment)
		return nil
	}
	if contentType != 23 || flow.cipherSuite == 0 || len(flow.clientRandom) != 32 {
		return nil
	}
	if flow.cipherSuite != 0x1301 && flow.cipherSuite != 0x1302 {
		return nil
	}
	if len(dir.pending) >= maxPendingTLSRecordsPerDirection {
		return nil
	}
	dir.pending = append(dir.pending, record)
	return d.drainDirection(flow, dir, record.Direction)
}

// DrainPending retries encrypted records after Chrome has appended fresh
// traffic secrets to its key log, even if no later packet arrives.
func (d *TLS13Decryptor) DrainPending() []Event {
	var out []Event
	for _, flow := range d.flows {
		for direction, state := range flow.directions {
			out = append(out, d.drainDirection(flow, state, direction)...)
		}
	}
	return out
}

func (d *TLS13Decryptor) drainDirection(flow *tls13FlowState, dir *tls13DirectionState, direction string) []Event {
	var out []Event
	for len(dir.pending) > 0 {
		record := dir.pending[0]
		role := "SERVER"
		if direction == flow.clientDirection {
			role = "CLIENT"
		}
		handshakeSecret := d.keys.secret(flow.clientRandom, role+"_HANDSHAKE_TRAFFIC_SECRET")
		appSecret := d.keys.secret(flow.clientRandom, role+"_TRAFFIC_SECRET_0")
		if len(handshakeSecret) > 0 {
			if plain, err := openTLS13Record(record.tlsRecord, flow.cipherSuite, handshakeSecret, dir.handshakeSeq); err == nil {
				dir.handshakeSeq++
				if innerType, content := stripTLS13InnerPlaintext(plain); innerType == 22 {
					d.consumeHandshake(flow, dir, direction, content)
				}
				dir.pending = dir.pending[1:]
				continue
			}
		}
		if len(appSecret) == 0 {
			return out
		}
		plain, err := openTLS13Record(record.tlsRecord, flow.cipherSuite, appSecret, dir.applicationSeq)
		if err != nil {
			return out
		}
		innerType, content := stripTLS13InnerPlaintext(plain)
		if innerType != 23 {
			dir.applicationSeq++
			dir.pending = dir.pending[1:]
			continue
		}
		dir.applicationSeq++
		out = append(out, dir.websocket.Feed(content, record)...)
		dir.pending = dir.pending[1:]
	}
	return out
}

func (d *TLS13Decryptor) consumeHandshake(flow *tls13FlowState, state *tls13DirectionState, direction string, data []byte) {
	state.handshakeBuffer = append(state.handshakeBuffer, data...)
	for len(state.handshakeBuffer) >= 4 {
		length := int(state.handshakeBuffer[1])<<16 | int(state.handshakeBuffer[2])<<8 | int(state.handshakeBuffer[3])
		if length > 1<<20 {
			state.handshakeBuffer = nil
			return
		}
		if len(state.handshakeBuffer) < 4+length {
			return
		}
		kind := state.handshakeBuffer[0]
		body := state.handshakeBuffer[4 : 4+length]
		switch kind {
		case 1: // ClientHello
			if len(body) >= 34 {
				flow.clientRandom = append([]byte(nil), body[2:34]...)
				flow.clientDirection = direction
			}
		case 2: // ServerHello
			if len(body) >= 38 {
				sessionIDLength := int(body[34])
				suiteAt := 35 + sessionIDLength
				if suiteAt+2 <= len(body) {
					flow.cipherSuite = binary.BigEndian.Uint16(body[suiteAt : suiteAt+2])
				}
			}
		}
		state.handshakeBuffer = append(state.handshakeBuffer[:0], state.handshakeBuffer[4+length:]...)
	}
}

func openTLS13Record(record []byte, suite uint16, trafficSecret []byte, sequence uint64) ([]byte, error) {
	var h func() hash.Hash
	switch suite {
	case 0x1301:
		h = sha256.New
	case 0x1302:
		h = sha512.New384
	default:
		return nil, fmt.Errorf("unsupported TLS 1.3 cipher suite 0x%04x", suite)
	}
	keyLength := 16
	if suite == 0x1302 {
		keyLength = 32
	}
	key := hkdfExpandLabel(trafficSecret, "key", keyLength, h)
	iv := hkdfExpandLabel(trafficSecret, "iv", 12, h)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(record) < 5+aead.Overhead() {
		return nil, fmt.Errorf("invalid TLS ciphertext record")
	}
	nonce := append([]byte(nil), iv...)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], sequence)
	for i := 0; i < len(seq); i++ {
		nonce[len(nonce)-len(seq)+i] ^= seq[i]
	}
	return aead.Open(nil, nonce, record[5:], record[:5])
}

func hkdfExpandLabel(secret []byte, label string, length int, newHash func() hash.Hash) []byte {
	fullLabel := []byte("tls13 " + label)
	info := make([]byte, 2+1+len(fullLabel)+1)
	binary.BigEndian.PutUint16(info[:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[len(info)-1] = 0
	mac := hmac.New(newHash, secret)
	var previous []byte
	result := make([]byte, 0, length)
	for counter := byte(1); len(result) < length; counter++ {
		mac.Reset()
		mac.Write(previous)
		mac.Write(info)
		mac.Write([]byte{counter})
		previous = mac.Sum(nil)
		result = append(result, previous...)
	}
	return result[:length]
}

func stripTLS13InnerPlaintext(plain []byte) (byte, []byte) {
	i := len(plain) - 1
	for i >= 0 && plain[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil
	}
	return plain[i], plain[:i]
}

type wsRecordSpan struct {
	start  int
	end    int
	record TLSRecordRef
	meta   Event
}

type webSocketStreamParser struct {
	direction  string
	httpBuffer []byte
	upgraded   bool
	buffer     []byte
	spans      []wsRecordSpan
}

func (p *webSocketStreamParser) Feed(data []byte, record Event) []Event {
	if !p.upgraded {
		p.httpBuffer = append(p.httpBuffer, data...)
		end := bytes.Index(p.httpBuffer, []byte("\r\n\r\n"))
		if end < 0 {
			if len(p.httpBuffer) > 64*1024 {
				p.httpBuffer = nil
			}
			return nil
		}
		header := strings.ToLower(string(p.httpBuffer[:end]))
		if !strings.Contains(header, "upgrade: websocket") && !strings.Contains(header, "websocket") {
			p.httpBuffer = append(p.httpBuffer[:0], p.httpBuffer[end+4:]...)
			return nil
		}
		p.upgraded = true
		data = append([]byte(nil), p.httpBuffer[end+4:]...)
		p.httpBuffer = nil
	}
	if len(data) == 0 {
		return nil
	}
	recordStart := len(p.buffer)
	p.buffer = append(p.buffer, data...)
	ref := TLSRecordRef{Timestamp: record.Timestamp, Version: record.TLSVersion, TCPProvenance: append([]SegmentProvenance(nil), record.TCPProvenance...)}
	if record.TLSRecordStart != nil {
		ref.Start = *record.TLSRecordStart
	}
	if record.TLSRecordEnd != nil {
		ref.End = *record.TLSRecordEnd
	}
	p.spans = append(p.spans, wsRecordSpan{start: recordStart, end: len(p.buffer), record: ref, meta: record})
	return p.parseFrames()
}

func (p *webSocketStreamParser) parseFrames() []Event {
	var out []Event
	for len(p.buffer) >= 2 {
		b0, b1 := p.buffer[0], p.buffer[1]
		payloadLength := uint64(b1 & 0x7f)
		headerLength := 2
		if payloadLength == 126 {
			if len(p.buffer) < 4 {
				break
			}
			payloadLength = uint64(binary.BigEndian.Uint16(p.buffer[2:4]))
			headerLength = 4
		} else if payloadLength == 127 {
			if len(p.buffer) < 10 {
				break
			}
			payloadLength = binary.BigEndian.Uint64(p.buffer[2:10])
			headerLength = 10
		}
		masked := b1&0x80 != 0
		if masked {
			headerLength += 4
		}
		if payloadLength > maxDecryptedWebSocketFrame {
			p.buffer = nil
			p.spans = nil
			return out
		}
		frameLength := headerLength + int(payloadLength)
		if len(p.buffer) < frameLength {
			break
		}
		payloadStart := headerLength
		payload := append([]byte(nil), p.buffer[payloadStart:frameLength]...)
		if masked {
			maskAt := headerLength - 4
			for i := range payload {
				payload[i] ^= p.buffer[maskAt+i%4]
			}
		}
		var refs []TLSRecordRef
		var provenance []SegmentProvenance
		var source Event
		seen := map[string]bool{}
		for _, span := range p.spans {
			if span.end <= 0 || span.start >= frameLength {
				continue
			}
			key := fmt.Sprintf("%d:%d", span.record.Start, span.record.End)
			if !seen[key] {
				seen[key] = true
				refs = append(refs, span.record)
				provenance = append(provenance, span.record.TCPProvenance...)
				if source.Timestamp == "" || span.record.Timestamp > source.Timestamp {
					source = span.meta
				}
			}
		}
		hash := sha256.Sum256(payload)
		out = append(out, Event{Layer: "WebSocket", Timestamp: source.Timestamp, Direction: p.direction, Source: source.Source, Destination: source.Destination, Protocol: "WebSocket", Length: len(payload), SourcePort: source.SourcePort, DestinationPort: source.DestinationPort, TCPConnectionID: source.TCPConnectionID, WebSocketPayloadHash: hex.EncodeToString(hash[:]), WebSocketPayloadHex: hex.EncodeToString(payload), WebSocketPayloadLength: len(payload), WebSocketOpcode: int(b0 & 0x0f), WebSocketCompressed: b0&0x40 != 0, WebSocketTLSRecords: refs, TCPProvenance: dedupeProvenance(provenance)})
		p.buffer = append(p.buffer[:0], p.buffer[frameLength:]...)
		kept := p.spans[:0]
		for _, span := range p.spans {
			if span.end <= frameLength {
				continue
			}
			span.start -= frameLength
			span.end -= frameLength
			kept = append(kept, span)
		}
		p.spans = kept
	}
	return out
}

func dedupeProvenance(input []SegmentProvenance) []SegmentProvenance {
	seen := map[string]int{}
	out := make([]SegmentProvenance, 0, len(input))
	for _, p := range input {
		key := fmt.Sprintf("%s:%d>%s:%d:%d:%s", p.Source, p.SourcePort, p.Destination, p.DestinationPort, p.PacketSequence, p.Timestamp)
		if index, ok := seen[key]; ok {
			if p.Start < out[index].Start {
				out[index].Sequence = p.Sequence
				out[index].Start = p.Start
			}
			if p.End > out[index].End {
				out[index].End = p.End
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, p)
	}
	return out
}
