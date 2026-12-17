package myssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	xhttptunnel "github.com/NNdroid/xhttptunnel/tunnel"
)

func dialXHTTPSDK(ctx context.Context, cfg ProxyConfig, tlsEnabled bool) (net.Conn, error) {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	endpoint, path, err := sdkProxyEndpoint(cfg, scheme, "/stream")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.SshAddr) == "" {
		return nil, errors.New("ssh_addr is required")
	}
	if cfg.XhttpChunkSizeKB < 0 {
		return nil, errors.New("xhttp_chunk_size_kb must be non-negative")
	}
	if cfg.XhttpChunkSizeKB > 900 {
		return nil, errors.New("xhttp_chunk_size_kb must be <= 900")
	}
	// 与其他 TLS 隧道对齐：xhttp 的指纹校验在 xhttptunnel SDK 内（verifyFingerprint），
	// 当传入指纹为空串时它是 fail-open（返回 nil 校验器 → 接受任意证书）。而 raw/ws/quic/h2
	// 用的 MakePeerCertVerifier 在“开启校验却没给指纹”时会比对失败（fail-closed）。
	// 这里提前拒绝，避免 xhttp 在 verify_certificate_finger_print=true 却漏填
	// server_certificate_finger_print 时静默暴露于中间人。仅在启用 TLS 时生效。
	if tlsEnabled && cfg.VerifyCertificateFingerprint && strings.TrimSpace(cfg.ServerCertificateFingerprint) == "" {
		return nil, errors.New("verify_certificate_finger_print is enabled but server_certificate_finger_print is empty")
	}
	// The SDK dropped open/unauthenticated mode: NewClient rejects an empty
	// PSK. xhttp therefore always uses proxy_auth_token and ignores
	// proxy_auth_required (which still controls Basic/Bearer auth on the other
	// transports). Accepting a token even when the flag is false avoids
	// breaking existing configs that set the token but not the flag.
	psk := strings.TrimSpace(cfg.ProxyAuthToken)
	if psk == "" {
		return nil, errors.New("xhttp requires proxy_auth_token (PSK); the xhttptunnel SDK no longer supports unauthenticated mode")
	}
	// 下行传输模式：空/auto（默认）由 SDK 自适应（流式优先、轮询回退），
	// 也可强制 stream 或 poll。
	streamMode, err := normalizeXHTTPStreamMode(cfg.XhttpStreamMode)
	if err != nil {
		return nil, err
	}
	serverURL := strings.TrimRight(endpoint, "/") + path
	// Padding is a process-wide SDK policy. Passing it through
	// ClientConfig.Padding would pin one rule for the lifetime of the process
	// (a later Start with a different rule is rejected forever), so re-declare
	// it here instead. An empty spec selects the SDK's built-in default.
	if err := xhttptunnel.SetPadding(strings.TrimSpace(cfg.XhttpPadding)); err != nil {
		return nil, fmt.Errorf("invalid xhttp_padding: %w", err)
	}
	client, err := xhttptunnel.NewClient(xhttptunnel.ClientConfig{
		ServerURL:                 serverURL,
		PSK:                       psk,
		StreamMode:                streamMode,
		SNI:                       strings.TrimSpace(cfg.ServerName),
		Host:                      strings.TrimSpace(cfg.CustomHost),
		ALPN:                      normalizeXHTTPALPN(cfg.Alpn),
		Fingerprint:               sdkCertificateFingerprint(cfg),
		DialContext:               sdkTCPDialer(cfg),
		QUICDial:                  sdkQUICDialer(cfg),
		ChunkSizeKB:               cfg.XhttpChunkSizeKB,
		WindowSizeMB:              cfg.XhttpWindowSizeMB,
		MaxConns:                  cfg.XhttpMaxConns,
		MaxConcurrentPollRequests: cfg.XhttpMaxConcurrentPollRequests,
		Logger:                    sdkZap("xhttp"),
	})
	if err != nil {
		return nil, fmt.Errorf("create xhttptunnel client: %w", err)
	}
	client.SetEventHandler(emitXhttpEvent)
	conn, err := client.DialContext(ctx, "tcp", cfg.SshAddr)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	zlog.Infof("%s [Tunnel] ✅ xhttptunnel SDK connected | endpoint=%s target=%s", TAG, serverURL, cfg.SshAddr)
	return ownSDKConn(conn, client.Close), nil
}

// normalizeXHTTPStreamMode 归一化 xhttp_stream_mode 配置：
// 空值返回 ""（SDK 端等同于 auto 自适应），非法值报错。
func normalizeXHTTPStreamMode(value string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(value))
	switch mode {
	case "", "auto", "stream", "poll":
		return mode, nil
	default:
		return "", fmt.Errorf("xhttp_stream_mode must be one of: auto, stream, poll (got %q)", value)
	}
}

// emitXhttpEvent 将 xhttptunnel 的 typed 事件归一化后转发。
func emitXhttpEvent(ev xhttptunnel.Event) {
	e := TunnelEvent{Source: "xhttp"}
	switch ev := ev.(type) {
	case xhttptunnel.TunnelEstablished:
		e.Type = TunnelEventEstablished
		e.Session = ev.SessionID
		e.Detail = fmt.Sprintf("%s://%s", ev.Network, ev.Target)
	case xhttptunnel.TunnelDied:
		e.Type = TunnelEventDied
		e.Session = ev.SessionID
		e.Detail = "reason=" + ev.Reason
		e.ErrText = ev.Detail
	case xhttptunnel.Reconnecting:
		e.Type = TunnelEventReconnecting
		e.Session = ev.SessionID
		e.Attempt = ev.Nth
		e.Detail = "previous round ended: " + ev.Reason
	case xhttptunnel.TargetDenied:
		e.Type = TunnelEventTargetDenied
		e.Session = ev.SessionID
		e.Detail = "target=" + ev.Target + " remote=" + ev.Remote
	case xhttptunnel.AuthRejected:
		e.Type = TunnelEventTargetDenied // 归并为策略拒绝类
		e.Detail = "auth rejected by server"
	default:
		return
	}
	emitTunnelEvent(e)
}

func init() {
	// xhttp：TLS 由配置开关决定（明文 xhttp 与 TLS xhttp 同一类型）。
	registerSelfDial("xhttp", func(ctx context.Context, cfg ProxyConfig) (net.Conn, error) {
		return dialXHTTPSDK(ctx, cfg, cfg.TunnelTLSEnabled)
	})
}
