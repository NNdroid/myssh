package myssh

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// newSSHHTTPTransport preserves one-shot HTTP connections for speed tests.
func newSSHHTTPTransport(sshClient *ssh.Client, timeout time.Duration) *http.Transport {
	return newSSHHTTPTransportWithKeepAlives(sshClient, timeout, false)
}

// newSSHLatencyHTTPTransport reuses the target TCP connection across the latency
// samples, avoiding a new direct-tcpip channel for each HTTP request.
func newSSHLatencyHTTPTransport(sshClient *ssh.Client, timeout time.Duration) *http.Transport {
	return newSSHHTTPTransportWithKeepAlives(sshClient, timeout, true)
}

// newSSHHTTPTransportWithKeepAlives opens cancellable direct-tcpip channels on
// the supplied SSH session. The caller owns the returned transport.
func newSSHHTTPTransportWithKeepAlives(sshClient *ssh.Client, timeout time.Duration, keepAlive bool) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return sshClient.DialContext(ctx, "tcp", addr)
		},
		DisableKeepAlives:     !keepAlive,
		ResponseHeaderTimeout: timeout,
	}
}

// ensureHTTPScheme 为缺少 scheme 的探测/测速 URL 补 http://。
// latency.go 与 speedtest.go 共用，避免重复前缀判断。
func ensureHTTPScheme(rawURL string) string {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return "http://" + rawURL
	}
	return rawURL
}
