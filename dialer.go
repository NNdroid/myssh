package myssh

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// OutboundDialer is the single policy boundary for every direct outbound socket.
// Implementations must create an unconnected socket, apply platform protection /
// physical-network binding in Control, and only then connect or send packets.
type OutboundDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type protectedOutboundDialer struct {
	cfg     ProxyConfig
	timeout time.Duration
}

func (d *protectedOutboundDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if strings.HasPrefix(network, "udp") {
		// OutboundDialer follows net.Dialer semantics: UDP is connected to its
		// peer. The unconnected PacketConn path remains reserved for QUIC helpers.
		generation := engineGenerationFromContext(ctx)
		zlog.Debugf("%s [Socket-Lifecycle] event=socket_create engine_generation=%d network=%s remote_address=%s socket_create_timestamp=%s",
			TAG, generation, network, address, time.Now().UTC().Format(time.RFC3339Nano))
		dialer := newProtectedDialer(d.cfg, d.timeout)
		matchDialerNetwork(dialer, network)
		resolved, _, err := resolveIP4PDialAddress(ctx, dialer, network, address)
		if err != nil {
			return nil, err
		}
		conn, err := dialer.DialContext(ctx, network, resolved)
		if err != nil {
			return nil, err
		}
		fd := socketFD(conn)
		zlog.Infof("%s [Socket-Lifecycle] event=connected engine_generation=%d socket_id=%d fd=%d network=%s connect_timestamp=%s local_address=%s remote_address=%s",
			TAG, generation, fd, fd, network, time.Now().UTC().Format(time.RFC3339Nano), conn.LocalAddr(), conn.RemoteAddr())
		return wrapSocketDiagnostics(conn, "udp", generation), nil
	}
	conn, _, err := dialSocketWithTimeout(ctx, d.cfg, network, address, d.timeout)
	if err == nil && conn != nil {
		conn = wrapSocketDiagnostics(conn, "raw", engineGenerationFromContext(ctx))
	}
	return conn, err
}

// NewOutboundDialer constructs the shared platform-aware outbound dialer.
// Callers should inject this interface instead of creating independent
// net.Dialer / http.Transport dial paths.
func NewOutboundDialer(cfg ProxyConfig, timeout time.Duration) OutboundDialer {
	return &protectedOutboundDialer{cfg: cfg, timeout: timeout}
}

func newProtectedResolver(cfg ProxyConfig, timeout time.Duration) *net.Resolver {
	base := &net.Dialer{Timeout: timeout}
	if cfg.BindInterface != "" {
		bindDevice(base, cfg.BindInterface)
	}
	base = wrapLinuxSocketMark(wrapSocketMarkForInterface(wrapAndroidProtect(base), cfg.BindInterface), effectiveTProxyMark(cfg))
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Never inherit a VPN process-default DNS endpoint. Android supplies
			// the selected physical Network's DNS servers through SetPhysicalDnsServers.
			physicalAddress, err := physicalDNSAddress(address, network)
			if err != nil {
				return nil, err
			}
			matchDialerNetwork(base, network)
			return base.DialContext(ctx, network, physicalAddress)
		},
	}
}

func newProtectedDialer(cfg ProxyConfig, timeout time.Duration) *net.Dialer {
	dialer := &net.Dialer{Timeout: timeout, Resolver: newProtectedResolver(cfg, timeout)}
	if cfg.BindInterface != "" {
		zlog.Debugf("%s [Dialer] bind interface: %s", TAG, cfg.BindInterface)
		bindDevice(dialer, cfg.BindInterface)
	}
	// protect is applied before mark; both execute in Control after fd creation
	// and before connect. Android's protector binds the fd to the selected Network.
	return wrapLinuxSocketMark(wrapSocketMarkForInterface(wrapAndroidProtect(dialer), cfg.BindInterface), effectiveTProxyMark(cfg))
}

func dialProtected(ctx context.Context, cfg ProxyConfig, network, address string, timeout time.Duration) (net.Conn, error) {
	return NewOutboundDialer(cfg, timeout).DialContext(ctx, network, address)
}

// Desktop interface binding selects a local TCP address; UDP dials need the
// matching address type. Linux/Android fd-based binding has no LocalAddr.
func matchDialerNetwork(dialer *net.Dialer, network string) {
	if strings.HasPrefix(network, "udp") {
		if addr, ok := dialer.LocalAddr.(*net.TCPAddr); ok {
			dialer.LocalAddr = &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone}
		}
	}
}

// applyOptimiseForTcpConnection 对 TCP 连接应用套接字层优化：
// 关闭 Nagle（SetNoDelay，降低 SSH/交互流量的首包延迟）、
// 默认保留系统缓冲、keepalive 15s。
func applyOptimiseForTcpConnection(conn net.Conn) {
	applyTCPConfig(conn, ProxyConfig{})
}

func applyTCPConfig(conn net.Conn, cfg ProxyConfig) {
	// Diagnostic wrappers preserve the raw connection for socket-level tuning.
	for {
		unwrapper, ok := conn.(interface{ Unwrap() net.Conn })
		if !ok {
			break
		}
		conn = unwrapper.Unwrap()
	}
	// 底层 net.Conn 不一定是 *net.TCPConn
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		// 关闭 Nagle 算法
		if err := tcpConn.SetNoDelay(true); err != nil {
			zlog.Warnf("%s [TCP Tune] Failed to set NoDelay: %v", TAG, err)
		}

		// 读缓冲
		if cfg.TcpBufferKB > 0 {
			if err := tcpConn.SetReadBuffer(cfg.TcpBufferKB * 1024); err != nil {
				zlog.Warnf("%s [TCP Tune] Failed to set ReadBuffer: %v", TAG, err)
			}

			// 写缓冲
			if err := tcpConn.SetWriteBuffer(cfg.TcpBufferKB * 1024); err != nil {
				zlog.Warnf("%s [TCP Tune] Failed to set WriteBuffer: %v", TAG, err)
			}
		}

		// 启用 TCP Keep-Alive
		if err := tcpConn.SetKeepAlive(true); err != nil {
			zlog.Warnf("%s [TCP Tune] Failed to enable KeepAlive: %v", TAG, err)
		} else {
			// keepalive 探测间隔 15 秒
			if err := tcpConn.SetKeepAlivePeriod(time.Duration(tcpKeepaliveIntervalSec) * time.Second); err != nil {
				zlog.Warnf("%s [TCP Tune] Failed to set KeepAlive period: %v", TAG, err)
			}
		}

		zlog.Debugf("%s [TCP Tune] NoDelay, KeepAlive; configured buffer=%dKB (0=OS default)", TAG, cfg.TcpBufferKB)
	} else {
		zlog.Debugf("%s [TCP Tune] ⚠️ Current connection is not TCP, skipping optimization", TAG)
	}
}

func socketFD(conn net.Conn) int64 {
	if provider, ok := conn.(interface{ SocketFD() int64 }); ok {
		return provider.SocketFD()
	}
	provider, ok := conn.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return -1
	}
	raw, err := provider.SyscallConn()
	if err != nil {
		return -1
	}
	fd := int64(-1)
	if err := raw.Control(func(value uintptr) {
		fd = int64(value)
	}); err != nil {
		return -1
	}
	return fd
}

// dialSocket is the unified entry point for creating all underlying sockets.
// It handles timeouts, interface binding and IP4P resolution. The second return
// value is the effective address: for an IP4P target it is the decoded
// IPv4:port, otherwise the original address.
//
// UDP sockets are deliberately created UNCONNECTED. quic-go and kcp-go speak
// net.PacketConn: they call ReadFrom/WriteTo with an explicit peer. A connected
// UDP socket (what net.Dialer.DialContext returns) rejects those calls with
// "use of WriteTo with pre-connected connection", so the QUIC/KCP tunnels and
// the QUIC certificate probe cannot send a single packet. An unconnected
// *net.UDPConn still satisfies both net.Conn and net.PacketConn.
func dialSocket(ctx context.Context, cfg ProxyConfig, network, address string) (net.Conn, string, error) {
	return dialSocketWithTimeout(ctx, cfg, network, address, 10*time.Second)
}

func dialSocketWithTimeout(ctx context.Context, cfg ProxyConfig, network, address string, timeout time.Duration) (net.Conn, string, error) {
	return dialSocketInternal(ctx, cfg, network, address, timeout, false)
}

func dialSocketInternal(ctx context.Context, cfg ProxyConfig, network, address string, timeout time.Duration, allowECMPRace bool) (net.Conn, string, error) {
	generation := engineGenerationFromContext(ctx)
	zlog.Debugf("%s [Socket-Lifecycle] event=socket_create engine_generation=%d network=%s remote_address=%s socket_create_timestamp=%s", TAG, generation, network, address, time.Now().UTC().Format(time.RFC3339Nano))

	dialer := newProtectedDialer(cfg, timeout)
	if cfg.BindInterface == "" {
		zlog.Debugf("%s [Dialer] 🌐 No explicit interface requested; Android physical Network binding remains mandatory in VPN mode", TAG)
	}

	//
	// IP4P resolution.
	//
	// Must happen BEFORE DialContext because standard net.Dialer cannot
	// extract/replace the port encoded inside an IP4P AAAA record.
	//
	resolvedAddress, ip4p, err := resolveIP4PDialAddress(
		ctx,
		dialer,
		network,
		address,
	)
	if err != nil {
		zlog.Errorf(
			"%s [Dialer] ❌ IP4P resolution failed for %s: %v",
			TAG,
			address,
			err,
		)
		return nil, "", err
	}

	if ip4p {
		zlog.Infof(
			"%s [Dialer] 🧩 IP4P resolved: %s -> %s",
			TAG,
			address,
			resolvedAddress,
		)

		address = resolvedAddress
	}

	// The shared protected dialer owns the complete socket Control chain.
	// Control executes after fd creation and before connect / first UDP packet.
	matchDialerNetwork(dialer, network)

	if strings.HasPrefix(network, "udp") {
		conn, err := listenPacketUDP(ctx, dialer, network)
		if err != nil {
			zlog.Errorf("%s [Socket] ❌ Underlying UDP socket creation failed: %v", TAG, err)
			return nil, "", err
		}
		fd := socketFD(conn)
		zlog.Infof("%s [Socket-Lifecycle] event=socket_ready engine_generation=%d socket_id=%d fd=%d network=%s socket_ready_timestamp=%s local_address=%s remote_address=%s", TAG, generation, fd, fd, strings.ToUpper(network), time.Now().UTC().Format(time.RFC3339Nano), conn.LocalAddr(), address)
		return conn, address, nil
	}

	var conn net.Conn
	if allowECMPRace && shouldRaceTunnelTCP(cfg, network) {
		zlog.Debugf("%s [Dialer] 📞 Executing ECMP source-port race DialContext (count=%d)...", TAG, cfg.EcmpRaceCount)
		conn, err = dialTCPRace(ctx, dialer, network, address, cfg.EcmpRaceCount)
	} else {
		zlog.Debugf("%s [Dialer] 📞 Executing DialContext...", TAG)
		conn, err = dialer.DialContext(ctx, network, address)
	}
	if err != nil {
		zlog.Errorf("%s [Socket] ❌ Underlying %s connection failed: %v", TAG, strings.ToUpper(network), err)
		return nil, "", err
	}
	fd := socketFD(conn)
	zlog.Infof("%s [Socket-Lifecycle] event=connected engine_generation=%d socket_id=%d fd=%d network=%s connect_timestamp=%s local_address=%s remote_address=%s", TAG, generation, fd, fd, strings.ToUpper(network), time.Now().UTC().Format(time.RFC3339Nano), conn.LocalAddr(), conn.RemoteAddr())

	return conn, address, nil
}

// listenPacketUDP creates an unconnected UDP socket while reusing the exact
// same Control chain as the dialer (SO_BINDTODEVICE / VpnService.protect /
// SO_MARK) and the same LocalAddr chosen by bindDevice. Control is invoked on
// the socket right after creation, before any packet leaves, so protect/mark
// remain effective.
func listenPacketUDP(ctx context.Context, dialer *net.Dialer, network string) (net.Conn, error) {
	local := ""
	if dialer.LocalAddr != nil {
		local = dialer.LocalAddr.String()
	}
	lc := &net.ListenConfig{Control: dialer.Control}
	pc, err := lc.ListenPacket(ctx, network, local)
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(net.Conn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("UDP PacketConn %T does not implement net.Conn", pc)
	}
	return conn, nil
}

// dialTunnelTCP creates a primary tunnel TCP socket. Unlike NewOutboundDialer /
// dialProtected, this entry point may run ECMP source-port racing when enabled.
func dialTunnelTCP(ctx context.Context, cfg ProxyConfig, network, target string, timeout time.Duration) (net.Conn, error) {
	conn, _, err := dialSocketInternal(ctx, cfg, network, target, timeout, true)
	if err != nil {
		return nil, err
	}
	return wrapSocketDiagnostics(conn, "raw", engineGenerationFromContext(ctx)), nil
}

// dialTCP is a wrapper for creating a primary tunnel TCP socket.
func dialTCP(ctx context.Context, cfg ProxyConfig, target string) (net.Conn, error) {
	tcpConn, _, err := dialSocketInternal(ctx, cfg, "tcp", target, 10*time.Second, true)
	if err != nil {
		return nil, err
	}
	applyTCPConfig(tcpConn, cfg)
	return tcpConn, nil
}

// dialUDP is a wrapper for creating an unconnected UDP socket. The returned
// string is the IP4P-resolved peer address, which the tunnel handler must use
// instead of re-resolving the original (possibly IP4P-encoded) proxy_addr.
func dialUDP(ctx context.Context, cfg ProxyConfig, target string) (net.Conn, string, error) {
	conn, resolved, err := dialSocket(ctx, cfg, "udp", target)
	if err != nil {
		return nil, "", err
	}
	return wrapSocketDiagnostics(conn, "udp", engineGenerationFromContext(ctx)), resolved, nil
}

// resolveHostPort resolves a hostname using the protected physical-network
// resolver and returns a numeric endpoint for APIs such as quic-go that resolve
// internally through the process default resolver.
func resolveHostPort(ctx context.Context, resolver *net.Resolver, network, address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	if resolver == nil {
		return "", fmt.Errorf("protected resolver is required for hostname %q", host)
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve %s via protected resolver: %w", host, err)
	}
	wantIPv4 := strings.HasSuffix(network, "4")
	wantIPv6 := strings.HasSuffix(network, "6")
	for _, candidate := range ips {
		isIPv4 := candidate.IP.To4() != nil
		if (wantIPv4 && !isIPv4) || (wantIPv6 && isIPv4) {
			continue
		}
		ip := candidate.IP.String()
		if candidate.Zone != "" {
			ip += "%" + candidate.Zone
		}
		return net.JoinHostPort(ip, port), nil
	}
	return "", fmt.Errorf("no address matching network %q for %s", network, host)
}

// resolveIP4PTarget expands an IP4P literal or an IP4P AAAA record into the
// real IPv4:port. SDK tunnels own their dialers and therefore never pass through
// dialSocket; they call this helper to get the same IP4P behavior.
//
// DNS lookups use the same protected physical-network resolver as the subsequent
// socket dial, so IP4P discovery cannot escape through the VPN process default route.
func resolveIP4PTarget(ctx context.Context, cfg ProxyConfig, network, address string) (string, error) {
	dialer := newProtectedDialer(cfg, 5*time.Second)
	resolved, _, err := resolveIP4PDialAddress(ctx, dialer, network, address)
	return resolved, err
}

// ctxCloseConn 在引擎 ctx 取消时关闭底层连接，同时保证连接被正常关闭后
// 监视 goroutine 立即退出——否则每次拨号都会留下一个等到引擎停止才退出的
// goroutine，断线重连循环期间会持续累积。
type ctxCloseConn struct {
	net.Conn
	closeCh    chan struct{}
	once       sync.Once
	generation uint64
	fd         int64
	closeErr   error
}

func (c *ctxCloseConn) closeWithReason(reason string) error {
	c.once.Do(func() {
		close(c.closeCh)
		local, remote := "unknown", "unknown"
		if c.Conn.LocalAddr() != nil {
			local = c.Conn.LocalAddr().String()
		}
		if c.Conn.RemoteAddr() != nil {
			remote = c.Conn.RemoteAddr().String()
		}
		zlog.Warnf("%s [Socket-Lifecycle] event=socket_closed engine_generation=%d socket_id=%d fd=%d close_timestamp=%s close_reason=%s local_address=%s remote_address=%s",
			TAG, c.generation, c.fd, c.fd, time.Now().UTC().Format(time.RFC3339Nano), reason, local, remote)
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *ctxCloseConn) SocketFD() int64 { return c.fd }

func (c *ctxCloseConn) Close() error {
	return c.closeWithReason("explicit_close")
}

// ReadFrom / WriteTo 必须显式代理，不能靠嵌入提升。
//
// 后果很具体：ctxCloseConn 内嵌的是 net.Conn 接口，promoted surface 里没有
// ReadFrom/WriteTo，所以它不满足 net.PacketConn。而 quic 与 kcptun 都注册为
// "udp" 网络——dialTunnel 先给出 *net.UDPConn，紧接着就被 watchEngineCtx 包一层，
// handler 里的 `baseConn.(*net.UDPConn)` / `baseConn.(net.PacketConn)` 断言必然失败。
// QUIC 与 KCP 因此完全无法工作；更糟的是报错文案含 "requires a "，正好命中
// engine.go 的 isPermanentConfigError，引擎会当成配置错误**永久放弃重连**。
func (c *ctxCloseConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if pc, ok := c.Conn.(net.PacketConn); ok {
		return pc.ReadFrom(p)
	}
	return 0, nil, fmt.Errorf("ctxCloseConn: ReadFrom on non-packet conn %T", c.Conn)
}

func (c *ctxCloseConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if pc, ok := c.Conn.(net.PacketConn); ok {
		return pc.WriteTo(b, addr)
	}
	return 0, fmt.Errorf("ctxCloseConn: WriteTo on non-packet conn %T", c.Conn)
}

// watchEngineCtx 包装 conn，使其随引擎 ctx 取消而关闭。
func watchEngineCtx(ctx context.Context, conn net.Conn) net.Conn {
	c := &ctxCloseConn{
		Conn:       conn,
		closeCh:    make(chan struct{}),
		generation: engineGenerationFromContext(ctx),
		fd:         socketFD(conn),
	}
	go func() {
		select {
		case <-ctx.Done():
			reason := "context_canceled"
			if c.generation != 0 && !engineGenerationRunning(c.generation) {
				reason = "engine_shutdown"
			}
			_ = c.closeWithReason(reason)
		case <-c.closeCh:
		}
	}()
	return c
}

// dialTunnel 按 tunnel 类型查注册表，先建立底层连接再交给对应 handler 完成协议握手。
func dialTunnel(ctx context.Context, cfg ProxyConfig) (net.Conn, error) {
	tunnelType := strings.ToLower(cfg.TunnelType)
	if tunnelType == "" {
		tunnelType = "raw"
	}

	proto, err := GetTunnel(tunnelType)
	if err != nil {
		return nil, err
	}

	target := cfg.ProxyAddr
	// raw模式且未开启tls则是纯SSH
	if tunnelType == "raw" && !cfg.TunnelTLSEnabled {
		target = cfg.SshAddr
	}

	zlog.Infof("%s [Tunnel] 1. Preparing to establish underlying connection, Target: %s, Mode: %s, Network requirement: %s", TAG, target, tunnelType, proto.Network)

	var baseConn net.Conn

	//  info
	switch proto.Network {
	case "tcp":
		baseConn, err = dialTCP(ctx, cfg, target)
	case "udp":
		var resolved string
		baseConn, resolved, err = dialUDP(ctx, cfg, target)
		if err == nil && resolved != "" {
			// QUIC/KCP handlers derive their remote address from cfg.ProxyAddr.
			// For an IP4P target that would be the 2001:: literal (and port 0),
			// so hand them the decoded IPv4:port actually used by the socket.
			cfg.ProxyAddr = resolved
		}
	case "custom":
		zlog.Infof("%s [Tunnel] ⚡ Underlying dialing taken over by protocol (on-demand lazy loading)", TAG)
		baseConn = nil
	default:
		baseConn = nil
	}

	// 底层连接建立失败时直接报错，不再交给 Handler
	if err != nil {
		return nil, err
	}

	// 把 baseConn 交给对应 tunnel handler 完成协议握手 (例如 HTTP/3, WebSocket, Base SSH 等场景)
	if baseConn != nil {
		// socket 生命周期按隧道声明选择：共享型（QUIC）挂引擎 ctx——缓存的
		// 连接要跨会话复用，绑到拨号 ctx 会让探测（6s ctx）或首个请求结束
		// 就把 socket 关掉，缓存名存实亡；非共享型维持拨号 ctx，会话结束
		// socket 随之回收。引擎未运行（独立探测）时退回拨号 ctx，避免
		// 「测完就丢」的连接在无人管理的 Background ctx 下滞留。
		lifetimeCtx := ctx
		if proto.SharedSocket {
			if eng := currentEngineCtx(); eng != context.Background() {
				lifetimeCtx = eng
			}
		}
		baseConn = watchEngineCtx(lifetimeCtx, baseConn)
	}
	targetConn, err := proto.Handler(ctx, cfg, baseConn)
	if err != nil && baseConn != nil {
		baseConn.Close()
	}
	if err == nil {
		targetConn = wrapTransportDiagnostics(targetConn, tunnelType, engineGenerationFromContext(ctx))
	}

	return targetConn, err
}

// DialNode is the unified function for establishing a tunnel and an SSH connection
func DialNode(ctx context.Context, cfg ProxyConfig, isPing bool) (*ssh.Client, net.Conn, error) {
	if err := validatePerformanceConfig(cfg); err != nil {
		return nil, nil, err
	}
	conn, err := dialTunnel(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel err: %w", err)
	}

	client, err := dialSSH(ctx, conn, cfg, isPing)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("ssh err: %w", err)
	}
	return client, conn, nil
}

// decodeIP4PIP reports whether ip is a NATMap IP4P literal and, if so, the
// encoded IPv4 address and port.
//
// IP4P packs an IPv4 address plus port into an IPv6 literal under the
// 2001::/80 prefix: 2001::<port>:<ipv4>, e.g. 2001::3039:102:304 =
// 1.2.3.4:12345. Only the first 10 bytes are fixed, so validation is a prefix
// check plus a zero check on bytes 2-9.
func decodeIP4PIP(ip net.IP) (net.IP, uint16, bool) {
	v6 := ip.To16()
	if v6 == nil || v6[0] != 0x20 || v6[1] != 0x01 {
		return nil, 0, false
	}
	for i := 2; i < 10; i++ {
		if v6[i] != 0 {
			return nil, 0, false
		}
	}
	port := binary.BigEndian.Uint16(v6[10:12])
	return net.IPv4(v6[12], v6[13], v6[14], v6[15]), port, true
}

// resolveIP4PDialAddress checks whether address is an IP4P literal or whether
// its hostname has an IP4P AAAA record.
//
// If IP4P is found:
//
//	example.com:0
//	    ↓ AAAA
//	2001::3039:102:304
//	    ↓
//	1.2.3.4:12345
//
// If no IP4P record exists, the original address is returned unchanged so
// net.Dialer can continue using the normal DNS resolution path.
func resolveIP4PDialAddress(
	ctx context.Context,
	dialer *net.Dialer,
	network string,
	address string,
) (string, bool, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		// Let net.Dialer handle malformed/non-host:port addresses later.
		return address, false, nil
	}

	//
	// 1. address itself may already contain an IP4P literal:
	//
	//    [2001::3039:102:304]:0
	//
	if ip := net.ParseIP(host); ip != nil {
		ipv4, port, ok := decodeIP4PIP(ip)
		if !ok {
			return address, false, nil
		}

		if network == "tcp6" || network == "udp6" {
			return "", false, fmt.Errorf(
				"IP4P resolves to IPv4 and cannot be used with network %q",
				network,
			)
		}

		return net.JoinHostPort(
			ipv4.String(),
			strconv.Itoa(int(port)),
		), true, nil
	}

	//
	// 2. Hostname: explicitly query AAAA (short-TTL cached, see lookupIP6Cached).
	//
	// Use the Dialer's resolver when configured, otherwise use Go's default
	// resolver. This keeps behavior consistent with net.Dialer as much as
	// possible.
	resolver := dialer.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ips, err := lookupIP6Cached(ctx, resolver, host)
	if err != nil {
		// IMPORTANT:
		// Failure to obtain AAAA does NOT mean dialing must fail.
		//
		// There may still be a normal A record, so return the original address
		// and let net.Dialer perform its normal resolution.
		return address, false, nil
	}

	endpoints := ip4pEndpointsFromIPs(ips)
	if len(endpoints) > 0 {
		if network == "tcp6" || network == "udp6" {
			return "", false, fmt.Errorf(
				"IP4P resolves to IPv4 and cannot be used with network %q",
				network,
			)
		}
		// 排序后取最小者：同一主机的多条 IP4P AAAA（各编码着不同端口）在
		// LookupIP 里的返回顺序不保证稳定，跨查询必须保持确定性，否则
		// watchdog 会把「顺序抖动」误判成端点变化而反复强制重连。
		return endpoints[0], true, nil
	}

	// No IP4P AAAA found.
	return address, false, nil
}

// ip4pEndpointsFromIPs 把 AAAA 结果里的 IP4P 记录解成 IPv4:port 并排序，
// 供拨号路径与 watchdog 共用同一套选取规则（不能各算各的，否则比较会漂移）。
func ip4pEndpointsFromIPs(ips []net.IP) []string {
	var endpoints []string
	for _, ip := range ips {
		ipv4, port, ok := decodeIP4PIP(ip)
		if !ok {
			continue
		}
		endpoints = append(endpoints, net.JoinHostPort(
			ipv4.String(),
			strconv.Itoa(int(port)),
		))
	}
	slices.Sort(endpoints)
	return endpoints
}

// IP4P AAAA 探测查询的短 TTL 缓存。SDK 拨号器每次建连都会做一次 IP4P 探测，
// 缓存 30s 内的结果，把主机名节点热路径上翻倍的 DNS 流量消掉一跳
// （DialContext 自身的解析是 net.Dialer 内建行为，不在本缓存职责内）。
const (
	ip4pAAAACacheTTL   = 30 * time.Second
	ip4pAAAACacheLimit = 1024
)

type ip4pAAAAEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

var (
	ip4pAAAACacheMu sync.RWMutex
	ip4pAAAACache   = make(map[string]ip4pAAAAEntry)
)

// lookupIP6Cached 是 resolver.LookupIP(ctx, "ip6", host) 的缓存版。
// 只缓存成功结果：查询失败保持"逐次重试、失败不阻塞正常拨号"的语义；
// 缓存按主机名共享；物理网络切换时由 notifyNetworkChanged 清空，避免跨网络复用旧结果。
func lookupIP6Cached(ctx context.Context, resolver *net.Resolver, host string) ([]net.IP, error) {
	now := time.Now()
	ip4pAAAACacheMu.RLock()
	e, ok := ip4pAAAACache[host]
	ip4pAAAACacheMu.RUnlock()
	if ok && now.Before(e.expiresAt) {
		return e.ips, nil
	}

	ips, err := resolver.LookupIP(ctx, "ip6", host)
	if err != nil {
		return nil, err
	}

	storeIP6Cache(host, ips)
	return ips, nil
}

// storeIP6Cache 把一次 fresh AAAA 查询写入短 TTL 缓存。watchdog 每次检测到
// 新结果时也调用它，保证 AutoSSH 重连时 lookupIP6Cached 命中的是新端点，
// 而不是等旧的 30s 缓存过期后还得再碰一次上游 DNS 的 TTL。
func storeIP6Cache(host string, ips []net.IP) {
	ip4pAAAACacheMu.Lock()
	if len(ip4pAAAACache) >= ip4pAAAACacheLimit {
		// 键是用户配置的节点主机名，正常远达不到上限；到顶说明有异常写入源，
		// 整体重建防止无界增长。逐条 LRU 淘汰的成本在这里不划算。
		ip4pAAAACache = make(map[string]ip4pAAAAEntry)
	}
	ip4pAAAACache[host] = ip4pAAAAEntry{
		ips:       slices.Clone(ips),
		expiresAt: time.Now().Add(ip4pAAAACacheTTL),
	}
	ip4pAAAACacheMu.Unlock()
}

// clearIP4PAAAACache 在引擎停止时清空，避免 stop→start 换节点后旧主机名
// 的 AAAA 结果仍被复用一个 TTL 周期。
func clearIP4PAAAACache() {
	ip4pAAAACacheMu.Lock()
	ip4pAAAACache = make(map[string]ip4pAAAAEntry)
	ip4pAAAACacheMu.Unlock()
}
