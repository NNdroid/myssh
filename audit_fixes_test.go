package myssh

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/txthinking/socks5"
)

func TestTunnelRegistryConcurrentAccess(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			name := "audit_reg_" + string(rune('a'+i))
			RegisterTunnel(name, "tcp", func(_ context.Context, _ ProxyConfig, conn net.Conn) (net.Conn, error) {
				return conn, nil
			})
			defer unregisterTunnel(name)
			if _, err := GetTunnel(name); err != nil {
				t.Errorf("GetTunnel(%q) unexpected error: %v", name, err)
			}
		}()
	}
	wg.Wait()
}

func TestLocalDnsServerStopClosesDoHAndRejectsEmptyQuestion(t *testing.T) {
	prev := localDnsServer.Load()
	lds := NewLocalDnsServer("", "")
	defer func() {
		lds.Stop()
		localDnsServer.Store(prev)
	}()

	lds.directDoH = &http.Client{}
	lds.proxiedDoH = &http.Client{}

	if _, _, _, err := lds.lookupDNS(&dns.Msg{}); err == nil {
		t.Fatal("expected lookupDNS with empty Question to fail")
	}

	lds.Stop()
	lds.dohMu.Lock()
	direct := lds.directDoH
	proxied := lds.proxiedDoH
	lds.dohMu.Unlock()
	if direct != nil || proxied != nil {
		t.Fatalf("expected Stop() to clear DoH clients, got direct=%v proxied=%v", direct, proxied)
	}
}

func TestNewRandomUploadReaderStreamsExactBytes(t *testing.T) {
	const wantBytes = 200*1024 + 17
	r := newRandomUploadReader(wantBytes)
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Read(buf)
		total += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected read error: %v", err)
		}
	}
	if total != wantBytes {
		t.Fatalf("streamed %d bytes, want %d", total, wantBytes)
	}
}

func TestRunUdpgwKeepAliveExitsImmediatelyOnClose(t *testing.T) {
	closed := make(chan struct{})
	var lastActive atomic.Int64
	lastActive.Store(time.Now().Unix())

	done := make(chan struct{})
	go func() {
		defer close(done)
		runUdpgwKeepAlive("test", closed, &lastActive, func() error {
			return io.ErrClosedPipe
		}, func() {})
	}()

	close(closed)
	select {
	case <-done:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("runUdpgwKeepAlive did not exit promptly after close")
	}
}

func TestSshProxyHandlerUDPPort53RespectsInFlightCap(t *testing.T) {
	h := &SshProxyHandler{ctx: context.Background()}
	prev := udpHandleInFlight.Swap(udpHandleMaxInFlight)
	defer udpHandleInFlight.Store(prev)

	var port [2]byte
	binary.BigEndian.PutUint16(port[:], 53)
	d := &socks5.Datagram{
		Atyp:    socks5.ATYPIPv4,
		DstAddr: []byte{1, 1, 1, 1},
		DstPort: port[:],
		Data:    []byte{0x01, 0x02}, // intentionally malformed to verify early drop
	}
	if err := h.UDPHandle(nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}, d); err != nil {
		t.Fatalf("expected overload drop to return nil, got %v", err)
	}
}
