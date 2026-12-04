//go:build android

package myssh

import (
	"errors"
	"testing"
)

type protectorTestRawConn struct{}

func (protectorTestRawConn) Control(fn func(uintptr)) error {
	fn(42)
	return nil
}
func (protectorTestRawConn) Read(func(uintptr) bool) error  { return nil }
func (protectorTestRawConn) Write(func(uintptr) bool) error { return nil }

type protectorTestImpl struct {
	result bool
	calls  int
}

func (p *protectorTestImpl) ProtectSocket(int32) bool {
	p.calls++
	return p.result
}

func TestAndroidProtectControlFailsClosedWhenRequiredProtectorMissing(t *testing.T) {
	RegisterProtector(nil)
	SetProtectorRequired(true)
	t.Cleanup(func() {
		SetProtectorRequired(false)
		RegisterProtector(nil)
	})

	err := androidProtectControl()("tcp", "example.com:443", protectorTestRawConn{})
	if !errors.Is(err, errSocketProtectionFailed) {
		t.Fatalf("expected typed socket-protection error, got %v", err)
	}
}

func TestAndroidProtectControlRejectsProtectFalse(t *testing.T) {
	protector := &protectorTestImpl{result: false}
	RegisterProtector(protector)
	SetProtectorRequired(true)
	t.Cleanup(func() {
		SetProtectorRequired(false)
		RegisterProtector(nil)
	})

	err := androidProtectControl()("tcp", "example.com:443", protectorTestRawConn{})
	if !errors.Is(err, errSocketProtectionFailed) {
		t.Fatalf("expected typed socket-protection error, got %v", err)
	}
	if protector.calls != 1 {
		t.Fatalf("ProtectSocket called %d times, want 1", protector.calls)
	}
}

func TestAndroidProtectControlProtectsSocketWhenRegistered(t *testing.T) {
	protector := &protectorTestImpl{result: true}
	RegisterProtector(protector)
	SetProtectorRequired(true)
	t.Cleanup(func() {
		SetProtectorRequired(false)
		RegisterProtector(nil)
	})

	if err := androidProtectControl()("tcp", "example.com:443", protectorTestRawConn{}); err != nil {
		t.Fatalf("unexpected protection error: %v", err)
	}
	if protector.calls != 1 {
		t.Fatalf("ProtectSocket called %d times, want 1", protector.calls)
	}
}
