package myssh

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// newSSHHTTPTransport creates a per-probe HTTP transport over an SSH client.
// HTTP keep-alive reuses the target TCP connection across probe samples; the
// caller closes this transport after the probe. DialContext opens a cancellable
// direct-tcpip channel on the existing SSH session.
func newSSHHTTPTransport(sshClient *ssh.Client, timeout time.Duration) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return sshClient.DialContext(ctx, "tcp", addr)
		},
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
