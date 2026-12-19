package myssh

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestNewOutboundDialerConnectsThroughSharedInterface(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
		accepted <- err
	}()

	dialer := NewOutboundDialer(ProxyConfig{}, time.Second)
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()

	if err := <-accepted; err != nil {
		t.Fatalf("Accept: %v", err)
	}
}

func TestProtectedResolverUsesGoResolver(t *testing.T) {
	resolver := newProtectedResolver(ProxyConfig{}, time.Second)
	if resolver == nil || !resolver.PreferGo || resolver.Dial == nil {
		t.Fatal("protected resolver must use Go resolver with protected DNS dial callback")
	}
}

func TestEngineGenerationDoesNotAllowStaleStop(t *testing.T) {
	first, _ := beginEngineGeneration()
	second, _ := beginEngineGeneration()

	if markEngineGenerationStopped(first) {
		t.Fatal("stale generation unexpectedly stopped the current engine")
	}
	if !engineGenerationRunning(second) {
		t.Fatal("current engine generation should remain running")
	}
	if !markEngineGenerationStopped(second) {
		t.Fatal("current generation should transition to stopped")
	}
}

func TestStaleGenerationCannotClearNewDialCancel(t *testing.T) {
	first, _ := beginEngineGeneration()
	second, _ := beginEngineGeneration()
	firstCanceled := false
	secondCanceled := false

	setActiveDialCancel(first, func() { firstCanceled = true })
	setActiveDialCancel(second, func() { secondCanceled = true })
	clearActiveDialCancel(first)
	cancelActiveDial()

	if firstCanceled {
		t.Fatal("stale generation cancellation callback should not be invoked")
	}
	if !secondCanceled {
		t.Fatal("current generation cancellation callback was lost")
	}
	markEngineGenerationStopped(second)
}

func TestUDPSocketDiagnosticsPreservePacketConn(t *testing.T) {
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := packet.(net.Conn)
	if !ok {
		_ = packet.Close()
		t.Fatalf("UDP PacketConn %T does not implement net.Conn", packet)
	}
	wrapped := wrapSocketDiagnostics(conn, "udp", 0)
	if _, ok := wrapped.(net.PacketConn); !ok {
		t.Fatalf("diagnostic wrapper %T must preserve net.PacketConn", wrapped)
	}
	if fd := socketFD(wrapped); fd < 0 {
		t.Fatalf("diagnostic wrapper lost native socket fd: %d", fd)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestNewOutboundDialerReturnsConnectedUDPSocket(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dialer := NewOutboundDialer(ProxyConfig{}, time.Second)
	conn, err := dialer.DialContext(context.Background(), "udp", server.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("dns-query")); err != nil {
		t.Fatalf("connected UDP Write: %v", err)
	}
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	if _, _, err := server.ReadFrom(buf); err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
}

func TestPhysicalDNSResolverNeverFallsBackWhenVPNRequiresIt(t *testing.T) {
	setPhysicalDNSRequired(true)
	SetPhysicalDnsServers("")
	t.Cleanup(func() {
		setPhysicalDNSRequired(false)
		SetPhysicalDnsServers("")
	})

	if _, err := physicalDNSAddress("10.0.0.1:53", "udp"); err == nil {
		t.Fatal("expected missing physical DNS servers to fail closed")
	}

	SetPhysicalDnsServers("1.1.1.1,8.8.8.8")
	address, err := physicalDNSAddress("10.0.0.1:53", "udp")
	if err != nil {
		t.Fatalf("physicalDNSAddress: %v", err)
	}
	if address == "10.0.0.1:53" {
		t.Fatal("resolver used the process-default DNS endpoint instead of physical DNS")
	}
	if address != "1.1.1.1:53" && address != "8.8.8.8:53" {
		t.Fatalf("unexpected physical DNS endpoint %q", address)
	}
}
