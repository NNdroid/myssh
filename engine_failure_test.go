package myssh

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/txthinking/socks5"
	"golang.org/x/crypto/ssh"
)

func TestIsPermanentConfigErrorClassifiesTerminalFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "socket protection failure", err: errors.Join(errors.New("dial failed"), errSocketProtectionFailed), want: true},
		{name: "SSH authentication rejected", err: &ssh.ServerAuthError{Errors: []error{errors.New("password rejected")}}, want: true},
		{name: "SSH host key mismatch", err: &ssh.HostKeyCallbackError{Err: errors.New("host key mismatch")}, want: true},
		{name: "private key parse failure", err: errors.New("ssh err: unable to parse private key: no key found"), want: true},
		{name: "bad credentials text alone is not enough", err: errors.New("connection reset by peer"), want: false},
		{name: "TLS record MAC is transient", err: errors.New("ssh: handshake failed: invalid record MAC"), want: false},
		{name: "HTTP protocol response can be transient", err: errors.New("invalid protocol: 502 Bad Gateway"), want: false},
		{name: "dial timeout is transient", err: errors.New("dial tcp 192.0.2.1:22: i/o timeout"), want: false},
		{name: "nil", err: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPermanentConfigError(tt.err); got != tt.want {
				t.Fatalf("isPermanentConfigError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

type terminalFailureTestHandler struct{}

func (terminalFailureTestHandler) TCPHandle(*socks5.Server, *net.TCPConn, *socks5.Request) error {
	return nil
}
func (terminalFailureTestHandler) UDPHandle(*socks5.Server, *net.UDPAddr, *socks5.Datagram) error {
	return nil
}
func (terminalFailureTestHandler) reapUDPSessions(ctx context.Context) {
	<-ctx.Done()
}

func TestShutdownFailedEngineUnblocksSocksServer(t *testing.T) {
	initLoggerIfNeed()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	srv, err := socks5.NewClassicServer(addr, "", "", "", 0, 60)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := prepareSocksServer(ctx, srv); err != nil {
		cancel()
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		_ = serveSocks(ctx, srv, terminalFailureTestHandler{})
		close(done)
	}()
	// Let serveSocks enter AcceptTCP before closing its listener.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if value, ok := preparedSocks.Load(srv); ok && value.(*socksRuntime).listener != nil {
			break
		}
		if time.Now().After(deadline) {
			shutdownFailedEngine(cancel, nil, srv)
			t.Fatal("SOCKS runtime was not prepared")
		}
		time.Sleep(time.Millisecond)
	}

	shutdownFailedEngine(cancel, nil, srv)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("SOCKS server remained alive after terminal engine shutdown")
	}
}

func TestPrepareSocksServerRejectsOccupiedPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	srv, err := socks5.NewClassicServer(listener.Addr().String(), "", "", "", 0, 60)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareSocksServer(context.Background(), srv); err == nil {
		t.Fatal("expected occupied SOCKS5 TCP port to fail")
	}
}

func TestLocalDNSStartRejectsOccupiedUDPPort(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	server := NewLocalDnsServer("", "")
	defer server.Stop()
	if err := server.Start(listener.LocalAddr().String()); err == nil {
		t.Fatal("expected occupied local DNS UDP port to fail")
	}
}
