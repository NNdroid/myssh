//go:build !linux || android

package myssh

import (
	"context"
	"fmt"
	"runtime"
)

type tproxyServer struct{}

func fillPlatformTProxyStatus(_ *TProxyStatus) {}

func startTProxyServer(_ context.Context, cfg ProxyConfig) (*tproxyServer, error) {
	ncfg, _ := normalizeTProxyConfig(cfg)
	err := fmt.Errorf("Linux TProxy inbound is only supported on desktop Linux (current OS: %s)", runtime.GOOS)
	setTProxyRuntimeStatus(false, ncfg, err.Error())
	return nil, err
}

func (s *tproxyServer) stop() {}
