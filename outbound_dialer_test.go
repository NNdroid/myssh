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
