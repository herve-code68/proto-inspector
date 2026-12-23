// Linux native-messaging packet monitor. Requires CAP_NET_RAW (or root).
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

type message struct {
	Type               string `json:"type"`
	Event              *Event `json:"event,omitempty"`
	Error              string `json:"error,omitempty"`
	TLSDecryptionReady bool   `json:"tlsDecryptionReady,omitempty"`
}

var outMu sync.Mutex

func emit(m message) {
	b, e := json.Marshal(m)
	if e != nil {
		return
	}
	outMu.Lock()
	defer outMu.Unlock()
	_ = binary.Write(os.Stdout, binary.LittleEndian, uint32(len(b)))
	_, _ = os.Stdout.Write(b)
}
func htons(v uint16) uint16 { return (v<<8)&0xff00 | v>>8 }
func main() {
	var n uint32
	if e := binary.Read(os.Stdin, binary.LittleEndian, &n); e != nil || n > 1<<20 {
		return
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(os.Stdin, b); e != nil {
		return
	}
	var cmd struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(b, &cmd) != nil || cmd.Type != "start" {
		emit(message{Type: "error", Error: "expected start command"})
		return
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0003)))
	if e != nil {
		emit(message{Type: "error", Error: fmt.Sprintf("packet capture unavailable: %v (Linux requires CAP_NET_RAW)", e)})
		return
	}
	defer syscall.Close(fd)
	emit(message{Type: "status"})
	buf := make([]byte, 65536)
	locals := localAddresses()
	streams := NewTCPStreamTracker()
	keyLogPath := os.Getenv("PROTO_INSPECTOR_TLS_KEYLOG")
	decryptReady := keyLogPath != ""
	if decryptReady {
		keyLog := NewTLSKeyLog()
		done := make(chan struct{})
		go WatchTLSKeyLog(keyLogPath, keyLog, done)
		streams.SetTLSDecryptor(NewTLS13Decryptor(keyLog))
		defer close(done)
	}
	// Periodically retry any TLS records received just before the key-log
	// watcher observed newly appended traffic secrets.
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 50_000})
	emit(message{Type: "status", TLSDecryptionReady: decryptReady})
	for {
		count, _, e := syscall.Recvfrom(fd, buf, 0)
		if e != nil {
			if e == syscall.EAGAIN || e == syscall.EWOULDBLOCK || e == syscall.EINTR {
				for _, pending := range streams.DrainTLS() {
					emit(message{Type: "event", Event: &pending})
				}
				continue
			}
			emit(message{Type: "error", Error: e.Error()})
			return
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		events := DecodeEthernet(buf[:count], now)
		for i := range events {
			ev := &events[i]
			ev.Direction = packetDirection(ev.Source, locals)
		}
		for _, ev := range ProcessPacketEvents(events, streams) {
			emit(message{Type: "event", Event: &ev})
		}
	}
}

func localAddresses() map[string]bool {
	out := map[string]bool{}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ip, _, e := net.ParseCIDR(a.String()); e == nil {
				out[ip.String()] = true
			}
		}
	}
	return out
}
func packetDirection(source string, local map[string]bool) string {
	if local[source] {
		return "outbound"
	}
	return "inbound"
}
