package myssh

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestEcmpRaceConfigValidationAndJSONTag(t *testing.T) {
	for _, valid := range []int{0, 1, 2, 4, ecmpRaceMaxCount} {
		cfg := ProxyConfig{EcmpRaceCount: valid}
		if err := validatePerformanceConfig(cfg); err != nil {
			t.Fatalf("validatePerformanceConfig(ecmp_race_count=%d) unexpected err: %v", valid, err)
		}
	}
	for _, invalid := range []int{-1, ecmpRaceMaxCount + 1} {
		cfg := ProxyConfig{EcmpRaceCount: invalid}
		err := validatePerformanceConfig(cfg)
		if err == nil {
			t.Fatalf("validatePerformanceConfig(ecmp_race_count=%d) expected error", invalid)
		}
		if !strings.Contains(err.Error(), "must be ") {
			t.Fatalf("expected permanent config error wording ('must be '), got: %v", err)
		}
	}

	b, err := json.Marshal(ProxyConfig{EcmpRaceCount: 4})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"ecmp_race_count":4`) {
		t.Fatalf("marshalled ProxyConfig missing ecmp_race_count tag: %s", string(b))
	}
}

func TestShouldRaceTunnelTCP(t *testing.T) {
	cases := []struct {
		count   int
		network string
		want    bool
	}{
		{0, "tcp", false},
		{1, "tcp", false},
		{2, "tcp", true},
		{4, "tcp4", true},
		{4, "tcp6", true},
		{4, "udp", false},
		{4, "udp4", false},
	}
	for _, tc := range cases {
		cfg := ProxyConfig{EcmpRaceCount: tc.count}
		if got := shouldRaceTunnelTCP(cfg, tc.network); got != tc.want {
			t.Errorf("shouldRaceTunnelTCP(count=%d, network=%q) = %v, want %v", tc.count, tc.network, got, tc.want)
		}
	}
}

func TestPickDistinctEphemeralPorts(t *testing.T) {
	if got := pickDistinctEphemeralPorts(0); got != nil {
		t.Fatalf("expected nil for count=0, got %v", got)
	}
	ports := pickDistinctEphemeralPorts(ecmpRaceMaxCount)
	if len(ports) != ecmpRaceMaxCount {
		t.Fatalf("expected %d ports, got %d", ecmpRaceMaxCount, len(ports))
	}
	seen := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p < ecmpRacePortMin || p > ecmpRacePortMax {
			t.Fatalf("port %d out of [%d, %d]", p, ecmpRacePortMin, ecmpRacePortMax)
		}
		if _, dup := seen[p]; dup {
			t.Fatalf("duplicate port %d in %v", p, ports)
		}
		seen[p] = struct{}{}
	}
}

func TestWithLocalPortPreservesIPAndZone(t *testing.T) {
	if got := withLocalPort(nil, 0); got != nil {
		t.Fatalf("expected nil for base=nil port=0, got %v", got)
	}
	gotNilBase, ok := withLocalPort(nil, 51234).(*net.TCPAddr)
	if !ok || gotNilBase.Port != 51234 || gotNilBase.IP != nil {
		t.Fatalf("unexpected TCPAddr for nil base: %#v", gotNilBase)
	}

	orig := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 0, Zone: "eth0"}
	got, ok := withLocalPort(orig, 52345).(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", withLocalPort(orig, 52345))
	}
	if !got.IP.Equal(orig.IP) || got.Zone != orig.Zone || got.Port != 52345 {
		t.Fatalf("unexpected cloned TCPAddr: %#v", got)
	}
	if orig.Port != 0 {
		t.Fatalf("withLocalPort mutated original TCPAddr: %#v", orig)
	}
}

func TestIsLocalBindErrorCrossPlatform(t *testing.T) {
	if isLocalBindError(nil) {
		t.Fatal("nil error must not be treated as bind error")
	}
	if isLocalBindError(errSocketProtectionFailed) {
		t.Fatal("socket protection failure must never be treated as bind error")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	inUseAddr := ln.Addr().(*net.TCPAddr)
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: inUseAddr.Port}}
	conn, err := d.DialContext(context.Background(), "tcp", inUseAddr.String())
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("expected bind error on in-use local port %d", inUseAddr.Port)
	}
	if !isLocalBindError(err) {
		t.Fatalf("expected isLocalBindError=true for %v (%T)", err, err)
	}
}

func TestDialTCPRaceIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name    string
		network string
		listen  string
	}{
		{"ipv4", "tcp", "127.0.0.1:0"},
		{"ipv6", "tcp", "[::1]:0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.listen)
			if err != nil {
				if tc.name == "ipv6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						buf := make([]byte, 8)
						n, _ := conn.Read(buf)
						if n > 0 {
							_, _ = conn.Write(buf[:n])
						}
					}(c)
				}
			}()

			base := &net.Dialer{Timeout: 2 * time.Second}
			conn, err := dialTCPRace(context.Background(), base, tc.network, ln.Addr().String(), 3)
			if err != nil {
				t.Fatalf("dialTCPRace: %v", err)
			}
			defer conn.Close()

			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, 4)
			if _, err := conn.Read(buf); err != nil {
				t.Fatalf("Read: %v", err)
			}
			if string(buf) != "ping" {
				t.Fatalf("echo = %q, want %q", string(buf), "ping")
			}

			_ = ln.Close()
			<-done
		})
	}
}

func TestDialTCPRacePicksFastestAndClosesLosers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu       sync.Mutex
		accepted []net.Conn
	)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()

	var calls atomic.Int32
	allEntered := make(chan struct{})
	var closeOnce sync.Once
	base := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			n := calls.Add(1)
			if n == 4 {
				closeOnce.Do(func() { close(allEntered) })
			}
			// Wait until every attempt has entered Control so the winner
			// cannot cancel a slow-to-schedule goroutine before it starts.
			select {
			case <-allEntered:
			case <-time.After(time.Second):
			}
			if n != 3 {
				// Delay attempts 1, 2, 4 slightly so attempt 3 wins first.
				time.Sleep(80 * time.Millisecond)
			}
			return nil
		},
	}

	winner, err := dialTCPRace(context.Background(), base, "tcp", ln.Addr().String(), 4)
	if err != nil {
		t.Fatalf("dialTCPRace: %v", err)
	}
	defer winner.Close()

	// Wait briefly for delayed losers to observe cancellation or get closed.
	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected 4 race attempts to enter Control, got %d", got)
	}

	// Verify server side sees losing connections closed while winner stays open.
	if _, err := winner.Write([]byte("ok")); err != nil {
		t.Fatalf("winner Write failed: %v", err)
	}
	winnerRemote := winner.LocalAddr().String()
	mu.Lock()
	conns := append([]net.Conn(nil), accepted...)
	mu.Unlock()

	for _, sc := range conns {
		defer sc.Close()
		_ = sc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 4)
		n, err := sc.Read(buf)
		if sc.RemoteAddr().String() == winnerRemote {
			if err != nil || string(buf[:n]) != "ok" {
				t.Fatalf("winner server conn expected 'ok', got (%q, %v)", string(buf[:n]), err)
			}
			continue
		}
		if err != io.EOF {
			t.Fatalf("losing server conn %s expected EOF (closed), got (%d, %v)", sc.RemoteAddr(), n, err)
		}
	}

	_ = ln.Close()
	<-acceptDone
}

func TestDialTCPRaceFailsClosedOnProtectionError(t *testing.T) {
	var calls atomic.Int32
	base := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			calls.Add(1)
			return errSocketProtectionFailed
		},
	}

	conn, err := dialTCPRace(context.Background(), base, "tcp", "127.0.0.1:1", 4)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("expected nil conn on socket protection failure")
	}
	if !errors.Is(err, errSocketProtectionFailed) {
		t.Fatalf("expected errSocketProtectionFailed, got %v", err)
	}
	if calls.Load() > 4 {
		t.Fatalf("expected no retry on protection failure, got %d Control calls", calls.Load())
	}
}

func TestDialTCPRaceAllFailOnCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	base := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialTCPRace(ctx, base, "tcp", "127.0.0.1:1", 3)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("expected nil conn on canceled context")
	}
	if err == nil {
		t.Fatal("expected error on canceled context")
	}
}

func TestNewOutboundDialerDoesNotECMPRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}(c)
		}
	}()

	cfg := ProxyConfig{EcmpRaceCount: 4}
	conn, err := NewOutboundDialer(cfg, 2*time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("NewOutboundDialer DialContext: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = conn.Close()
	_ = ln.Close()
	<-done

	if got := accepted.Load(); got != 1 {
		t.Fatalf("NewOutboundDialer must not trigger ECMP race; expected 1 accepted conn, got %d", got)
	}
}

func TestDialTCPWithECMPRaceConnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 8)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	cfg := ProxyConfig{EcmpRaceCount: 3}
	conn, err := dialTCP(context.Background(), cfg, ln.Addr().String())
	if err != nil {
		t.Fatalf("dialTCP: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "hi" {
		t.Fatalf("echo = %q, want hi", string(buf))
	}

	_ = ln.Close()
	<-done
}

func TestDialTunnelTCPWithECMPRaceConnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 8)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	cfg := ProxyConfig{EcmpRaceCount: 3}
	conn, err := dialTunnelTCP(context.Background(), cfg, "tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dialTunnelTCP: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("echo = %q, want ok", string(buf))
	}

	_ = ln.Close()
	<-done
}

func TestDialTCPRaceClampsCountToMax(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}(c)
		}
	}()

	var calls atomic.Int32
	allEntered := make(chan struct{})
	var closeOnce sync.Once
	base := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if calls.Add(1) == ecmpRaceMaxCount {
				closeOnce.Do(func() { close(allEntered) })
			}
			// Wait until the clamped set of attempts has started so a fast
			// winner cannot cancel an unscheduled goroutine on slow CI CPUs.
			select {
			case <-allEntered:
			case <-time.After(time.Second):
			}
			return nil
		},
	}

	conn, err := dialTCPRace(context.Background(), base, "tcp", ln.Addr().String(), ecmpRaceMaxCount+10)
	if err != nil {
		t.Fatalf("dialTCPRace: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = conn.Close()
	_ = ln.Close()
	<-done

	if got := calls.Load(); got != ecmpRaceMaxCount {
		t.Fatalf("expected count clamped to %d attempts, got %d", ecmpRaceMaxCount, got)
	}
}
