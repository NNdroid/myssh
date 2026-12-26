package myssh

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/txthinking/socks5"
	"golang.org/x/crypto/ssh"
)

// 本文件实现引擎生命周期：AutoSSH 连接循环、DNS/SOCKS5 启停、
// keepalive 监视与资源清理。共享状态定义见 proxy.go。

// isPermanentConfigError 判定拨号错误是否为配置类永久错误（类型不存在、
// 必填字段缺失、参数非法、密钥无法解析）——这类错误重连永远不会成功，
// AutoSSH 应终止而不是无限循环重试刷日志。
//
// 策略是宁漏勿滥：误判的代价是隧道被永久放弃（表现为"偶发永久掉线"且无
// 自愈），漏判的代价只是每 3 秒重试刷日志。因此这里只收录本仓库各配置
// 校验点的具体文案，绝不收录 "invalid " 这类泛化子串——旧实现的 "invalid "
// 会把 TLS/SSH 层的瞬断（如 invalid record MAC）与 tunnel_http 对远端响应
// 解析失败的 "invalid protocol"（远端行为，可重试）一并判成永久错误。
// 长期方向是源头改 sentinel error + errors.Is，文案匹配只是过渡兜底。
func isPermanentConfigError(err error) bool {
	if err == nil {
		return false
	}
	// These are typed failures, not transient network conditions. Preserve their
	// identity through DialNode's wrapping and classify them without matching text.
	if errors.Is(err, errSocketProtectionFailed) {
		return true
	}
	if errors.Is(err, errSSHAuthenticationFailed) || errors.Is(err, errSSHHostKeyRejected) {
		return true
	}
	msg := err.Error()
	for _, marker := range []string{
		"unsupported tunnel type",        // dialTunnel 注册表未命中
		" is required",                   // tunnel_*.go 必填字段校验
		"must be ",                       // config.go 参数范围校验
		"must contain ",                  // tunnel_udp_custom 参数校验
		"requires a ",                    // tunnel_sdk / QUIC / KCP 类型校验
		"not valid for",                  // 外部库的配置类错误
		"invalid DoH url",                // dns.go DoH 上游地址解析
		"invalid ipv6_egress_mode",       // ipv6_egress.go 模式校验
		"invalid icmp_custom_public_key", // tunnel_icmp_custom 密钥解析
		"unable to parse private key",    // ssh_client.go 密钥解析（确定性失败，旧实现漏判导致无限重试）
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// startSshTProxy 启动 AutoSSH mode 引擎：启动 DNS 服务、SOCKS5 服务，
// 并后台维持 SSH tunnel。返回 0 表示启动成功，非 0 表示失败。
func startSshTProxy(configJson string) int {
	engineLifecycleMu.Lock()
	defer engineLifecycleMu.Unlock()
	stopEngine()

	PrintAndroidUserInfo()

	var cfg ProxyConfig
	if err := json.Unmarshal([]byte(configJson), &cfg); err != nil {
		zlog.Errorf("%s [Core] ❌ Failed to parse config JSON: %v", TAG, err)
		emitError(-1, "config parse failed: "+err.Error())
		emitState(StateError, err.Error())
		return -1
	}
	if err := configureIPv6EgressFromJSON(configJson); err != nil {
		zlog.Errorf("%s [IPv6-Egress] ❌ Invalid policy: %v", TAG, err)
		emitError(-1, err.Error())
		emitState(StateError, err.Error())
		return -1
	}

	var ctx context.Context
	var cancel context.CancelFunc
	if err := validatePerformanceConfig(cfg); err != nil {
		emitError(-1, err.Error())
		emitState(StateError, err.Error())
		return -1
	}
	// 本地 SOCKS5 认证必须成对配置：库只有在 user/pass 同时非空时才启用
	// MethodUsernamePassword，只填一个会被静默忽略成免认证 —— 与配置者意图相
	// 反，宁可拒绝启动（原因与永久错误归类见 validateSocks5AuthConfig）。
	if err := validateSocks5AuthConfig(cfg); err != nil {
		zlog.Errorf("%s [Core] ❌ Invalid config: %v", TAG, err)
		emitError(-1, err.Error())
		emitState(StateError, err.Error())
		return -1
	}
	generation, generationCtx := beginEngineGeneration()
	mu.Lock()
	ctx, cancel = context.WithCancel(generationCtx)
	engineCancel = cancel
	engineCtxHolder.Store(&ctx)
	mu.Unlock()

	emitState(StateStarting, "")
	zlog.Infof("%s [Core] ==================== Starting proxy engine (AutoSSH mode) generation=%d ====================", TAG, generation)

	// 创建 DNS 服务实例
	lds := NewLocalDnsServer(cfg.UdpgwAddr, cfg.UdpgwVersion)

	// DNS is a required local ingress in VPN/TProxy mode. A bind failure must
	// fail Start instead of leaving a half-working engine that appears connected.
	if lds != nil {
		if err := lds.Start(cfg.DnsAddr); err != nil {
			msg := "local DNS failed to start on " + cfg.DnsAddr + ": " + err.Error()
			zlog.Errorf("%s [Core] ❌ %s", TAG, msg)
			stopEngine()
			emitError(-4, msg)
			emitState(StateError, msg)
			return -4
		}
	}

	srv, err := socks5.NewClassicServer(cfg.LocalAddr, "", cfg.Socks5AuthUser, cfg.Socks5AuthPass, 0, 60)
	if err != nil {
		stopEngine()
		zlog.Errorf("%s [SOCKS5] ❌ Failed to create SOCKS5 server instance: %v", TAG, err)
		emitError(-4, err.Error())
		emitState(StateError, err.Error())
		return -4
	}
	if cfg.Socks5AuthUser != "" && cfg.Socks5AuthPass != "" {
		zlog.Infof("%s [SOCKS5] 🔒 Inbound auth enabled (RFC 1929, user=%s)", TAG, cfg.Socks5AuthUser)
	} else {
		zlog.Infof("%s [SOCKS5] ⚠️ Inbound auth disabled (no socks5_auth_user/pass)", TAG)
	}

	mu.Lock()
	socksServer = srv
	mu.Unlock()

	if cfg.TproxyEnabled {
		ncfg, err := normalizeTProxyConfig(cfg)
		if err != nil {
			stopEngine()
			emitError(-4, err.Error())
			emitState(StateError, err.Error())
			return -4
		}
		globalTProxyMark.Store(int64(ncfg.Mark))
		tp, err := startTProxyServer(ctx, cfg)
		if err != nil {
			stopEngine()
			emitError(-4, err.Error())
			emitState(StateError, err.Error())
			return -4
		}
		tproxyStateMu.Lock()
		activeTProxyServer = tp
		tproxyStateMu.Unlock()
	} else {
		globalTProxyMark.Store(0)
	}

	baseHandler := &SshProxyHandler{
		ctx:          ctx,
		cfg:          cfg,
		UdpgwAddr:    cfg.UdpgwAddr, // 按 config 配置，空串则禁用 UDPGW
		UdpgwVersion: cfg.UdpgwVersion,
	}
	handler := &egressAwareSocksHandler{SshProxyHandler: baseHandler}

	if err := prepareSocksServer(ctx, srv); err != nil {
		stopEngine()
		emitError(-4, "local SOCKS5 listener failed: "+err.Error())
		emitState(StateError, "local SOCKS5 listener failed: "+err.Error())
		return -4
	}
	serverDone := make(chan struct{})
	engineServerDone = serverDone
	taskTrack()
	go func() {
		defer taskRelease()
		defer close(serverDone)
		zlog.Infof("%s [SOCKS5] 🚀 SOCKS5 proxy service started: %s", TAG, cfg.LocalAddr)
		if err := serveSocks(ctx, srv, handler); err != nil && ctx.Err() == nil {
			zlog.Errorf("%s [SOCKS5] ❌ Service exited abnormally: %v", TAG, err)
		}
		zlog.Infof("%s [SOCKS5] 🛑 SOCKS5 service has completely stopped", TAG)
	}()

	done := make(chan struct{})
	engineDone = done
	taskTrack()
	go func() {
		defer taskRelease()
		defer close(done)

		// Transient network failures keep retrying, but the interval grows
		// exponentially so a dead path cannot produce a fixed 3-second log loop.
		networkResetPending.Store(false)
		drainNetworkNotify()
		retryAttempt := 0
		for {
			select {
			case <-ctx.Done():
				zlog.Infof("%s [AutoSSH] Received global stop signal, daemon exiting", TAG)
				return
			default:
			}

			zlog.Infof("%s [AutoSSH] 🔄 Attempting to establish tunnel and SSH connection...", TAG)
			emitState(StateConnecting, cfg.SshAddr)
			emitNodeEvent(cfg.SshAddr, NodeEventConnecting, "")
			dialCtx, dialCancel := context.WithCancel(ctx)
			setActiveDialCancel(generation, dialCancel)
			client, _, err := DialNode(dialCtx, cfg, false)
			dialAbortedByNetwork := dialCtx.Err() != nil
			if ctx.Err() != nil {
				clearActiveDialCancel(generation)
				dialCancel()
				if client != nil {
					client.Close()
				}
				return
			}
			if dialAbortedByNetwork && networkResetPending.Swap(false) {
				clearActiveDialCancel(generation)
				dialCancel()
				if client != nil {
					client.Close()
				}
				retryAttempt = 0
				drainNetworkNotify()
				zlog.Infof("%s [AutoSSH] ⚡ In-flight dial aborted by physical network change; redialing immediately", TAG)
				continue
			}
			if err != nil {
				clearActiveDialCancel(generation)
				dialCancel()
				zlog.Errorf("%s [AutoSSH] ❌ Connection failed: %v", TAG, err)
				emitState(StateReconnecting, err.Error())
				emitNodeEvent(cfg.SshAddr, NodeEventFailed, err.Error())
				if networkResetPending.Swap(false) {
					retryAttempt = 0
					drainNetworkNotify()
					continue
				}
				// 配置类永久错误（类型不存在/必填缺失/参数非法）重连永远不会
				// 成功：报错误并终止重连循环，而不是每 3 秒刷一次失败。
				if isPermanentConfigError(err) {
					zlog.Errorf("%s [AutoSSH] 🛑 Permanent configuration error, giving up reconnects", TAG)
					emitError(-2, "permanent config error: "+err.Error())
					emitState(StateError, err.Error())
					mu.Lock()
					sshClient = nil
					activeSSHConfig = ProxyConfig{}
					mu.Unlock()
					// wgWait waits for every tracked task, not just AutoSSH. Close
					// DNS + SOCKS listeners as well or it can block forever after
					// the reconnect owner has already exited.
					shutdownFailedEngine(generation, cancel, lds, srv)
					return
				}
				retryAttempt++
				delay := autoSSHRetryDelay(retryAttempt)
				zlog.Warnf("%s [AutoSSH] ⏳ Retrying in %s (consecutive failures=%d)", TAG, delay, retryAttempt)
				wokeByNetwork, ok := waitRetryOrNetworkChange(ctx, delay)
				if !ok {
					return
				}
				if wokeByNetwork {
					retryAttempt = 0
				}
				continue
			}

			mu.Lock()
			if ctx.Err() != nil {
				mu.Unlock()
				clearActiveDialCancel(generation)
				dialCancel()
				client.Close()
				return
			}
			sshClient = client
			activeSSHConfig = cfg
			mu.Unlock()
			// The tunnel's base connection is wrapped by watchEngineCtx using dialCtx.
			// Keep that context alive for the entire SSH session: cancelling it here
			// would close a successfully established XHTTP/stream transport and make
			// client.Wait() report EOF immediately after the handshake.
			clearActiveDialCancel(generation)
			retryAttempt = 0
			startIPv6EgressProbe(client)
			zlog.Infof("%s [AutoSSH] ✅ SSH tunnel established successfully, global traffic taken over!", TAG)
			emitState(StateConnected, cfg.SshAddr)
			emitNodeEvent(cfg.SshAddr, NodeEventConnected, "")

			// keepalive 属于长生命周期后台任务，纳入 taskTrack 计数，
			// 保证 wgWait 能等到它退出（ctx 取消 / client 关闭后即返回）。
			connectionCtx, connectionCancel := context.WithCancel(ctx)
			taskTrack()
			go func() {
				defer taskRelease()
				maintainKeepAlive(connectionCtx, client)
			}()

			err = waitForSSHSession(client.Wait, dialCancel)
			// Withdraw the session immediately when Wait reports closure, before
			// state callbacks or reconnect backoff give a concurrent probe another
			// chance to borrow a dead SSH client.
			retireActiveSSHClient(client)
			connectionCancel()
			if ctx.Err() != nil {
				return
			}
			disconnectLayer := classifySSHDisconnect(err, ctx, generation)
			zlog.Warnf("%s [AutoSSH] ⚠️ Tunnel disconnected (%v), disconnect_layer=%s engine_generation=%d preparing to reconnect automatically...", TAG, err, disconnectLayer, generation)
			reason := "SSH connection closed"
			if err != nil {
				reason = err.Error()
			}
			emitState(StateReconnecting, reason)

			mu.Lock()
			if sshClient == client {
				sshClient = nil
				activeSSHConfig = ProxyConfig{}
			}
			mu.Unlock()

			killActiveProxyConnections()
			udpgwMap.Range(func(k, v any) bool {
				if udpgwMap.CompareAndDelete(k, v) {
					v.(net.Conn).Close()
				}
				return true
			})

			if networkResetPending.Swap(false) {
				retryAttempt = 0
				drainNetworkNotify()
				zlog.Infof("%s [AutoSSH] ⚡ Reconnecting immediately after physical network change", TAG)
				continue
			}
			retryAttempt++
			delay := autoSSHRetryDelay(retryAttempt)
			zlog.Warnf("%s [AutoSSH] ⏳ Reconnecting in %s after disconnect (consecutive failures=%d)", TAG, delay, retryAttempt)
			wokeByNetwork, ok := waitRetryOrNetworkChange(ctx, delay)
			if !ok {
				return
			}
			if wokeByNetwork {
				retryAttempt = 0
			}
		}
	}()

	// IP4P 端点（NATMap 重打洞后 AAAA 里的端口）变化时主动重建隧道，
	// 不必等 keepalive 发现静默断链。非 IP4P / 字面量节点内部会自行退出。
	startIP4PWatchdog(ctx, cfg)

	return 0
}

// shutdownFailedEngine terminates every long-lived task after a terminal
// connection failure. It deliberately does not wait for engineDone: it is
// called from the AutoSSH goroutine itself.
func shutdownFailedEngine(generation uint64, cancel context.CancelFunc, lds *LocalDnsServer, srv *socks5.Server) {
	markEngineGenerationStopped(generation)
	if cancel != nil {
		cancel()
	}
	if lds != nil {
		lds.Stop()
	}
	if srv != nil {
		stopSocksServer(srv)
	}
	tproxyStateMu.Lock()
	tp := activeTProxyServer
	activeTProxyServer = nil
	tproxyStateMu.Unlock()
	if tp != nil {
		tp.stop()
	}
	globalTProxyMark.Store(0)
}

// waitForSSHSession keeps the dial context (and therefore the non-shared tunnel
// transport wrapped by watchEngineCtx) alive until the SSH session has ended.
// Dial cancellation is still immediate on failed/aborted attempts; successful
// sessions release it only after Client.Wait returns.
func waitForSSHSession(wait func() error, cancelDial context.CancelFunc) error {
	defer cancelDial()
	return wait()
}

// stopSshTProxy 停止一切，执行 cleanup：关闭 SSH、DNS 与 SOCKS5 服务。
func stopSshTProxy() {
	engineLifecycleMu.Lock()
	defer engineLifecycleMu.Unlock()
	stopEngine()
}

// notifyNetworkChanged 让引擎立刻放弃当前 SSH 会话，交给 AutoSSH 循环在新
// 底层网络上重建。Android 在 Wi-Fi/蜂窝切换、丢网恢复后调用。
//
// 不调用的话，只能等 keepalive 的 18s 周期 + 8s 响应超时（最坏 26s）才
// 发现链路已死，期间所有经隧道的连接都会挂住。
//
// 同时丢弃 DNS 上游连接池/DoH 空闲连接：旧 socket 仍绑定在已失效的底层
// 网络上，继续复用只会让切换后的首批查询超时。
var (
	networkNotifyCh     = make(chan struct{}, 1)
	networkResetPending atomic.Bool
	activeDialMu        sync.Mutex
	activeDialCancel    context.CancelFunc
)

var activeDialGeneration uint64

func setActiveDialCancel(generation uint64, cancel context.CancelFunc) {
	activeDialMu.Lock()
	activeDialGeneration = generation
	activeDialCancel = cancel
	activeDialMu.Unlock()
}

func clearActiveDialCancel(generation uint64) {
	activeDialMu.Lock()
	if activeDialGeneration == generation {
		activeDialGeneration = 0
		activeDialCancel = nil
	}
	activeDialMu.Unlock()
}

func cancelActiveDial() {
	activeDialMu.Lock()
	cancel := activeDialCancel
	activeDialCancel = nil
	activeDialGeneration = 0
	activeDialMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func signalNetworkNotify() {
	select {
	case networkNotifyCh <- struct{}{}:
	default:
	}
}

func drainNetworkNotify() {
	for {
		select {
		case <-networkNotifyCh:
		default:
			return
		}
	}
}

func notifyNetworkChanged() {
	if lds := localDnsServer.Load(); lds != nil {
		lds.dropUpstreamPools()
	}
	closeQuicConnCache()
	clearIP4PAAAACache()
	networkResetPending.Store(true)
	cancelActiveDial()
	signalNetworkNotify()
	dropCurrentSSHSession("🌐 Network changed")
}

// dropCurrentSSHSession 让 AutoSSH 立刻放弃当前会话并重连。网络切换与
// IP4P 端点变化共用这一条路径：两者都不可能给已建立的 socket 换四元组，
// 唯一办法是让 client.Wait() 立即返回，由重连时的 IP4P 解析接上新端点。
func dropCurrentSSHSession(reason string) {
	client := takeActiveSSHClient()

	if client == nil {
		zlog.Infof("%s [AutoSSH] %s before an SSH session was established; nothing to reset", TAG, reason)
		return
	}
	zlog.Warnf("%s [AutoSSH] %s, dropping the current SSH session for an immediate reconnect", TAG, reason)
	client.Close()
}

func stopEngine() {
	state := currentEngineState.Load()
	if state != nil && state.Running {
		if markEngineGenerationStopped(state.Generation) {
			zlog.Infof("%s [Core] Engine generation stopped: engine_generation=%d", TAG, state.Generation)
		}
	}
	// 持锁只做「取快照 + 置空」，把 DNS Stop / SOCKS Shutdown / 遍历关闭
	// 连接等 I/O 全部移到锁外。旧实现全程持 mu：期间所有新建 TCP 连接都
	// 会阻塞在 TCPHandle 的 mu.Lock() 上，而关闭操作本身可能阻塞。
	mu.Lock()
	cancel := engineCancel
	engineCancel = nil
	b := context.Background()
	engineCtxHolder.Store(&b)
	lds := localDnsServer.Load()
	localDnsServer.Store(nil)
	srv := socksServer
	socksServer = nil
	client := sshClient
	sshClient = nil
	activeSSHConfig = ProxyConfig{}
	mu.Unlock()

	if cancel != nil {
		cancel()
	}
	// 换节点重启时不能沿用上一个节点域名的 AAAA 结果（含 watchdog 刚刷新的
	// IP4P 端点），否则新引擎的头 30s 会拨到旧端点。
	clearIP4PAAAACache()

	zlog.Infof("%s [Core] Stopping resources...", TAG)
	emitState(StateStopped, "")

	if lds != nil {
		lds.Stop()
	}
	if srv != nil {
		stopSocksServer(srv)
	}
	tproxyStateMu.Lock()
	tp := activeTProxyServer
	activeTProxyServer = nil
	tproxyStateMu.Unlock()
	if tp != nil {
		tp.stop()
	}
	globalTProxyMark.Store(0)
	closeQuicConnCache()
	if client != nil {
		client.Close()
	}
	if engineDone != nil {
		<-engineDone
		engineDone = nil
	}

	killActiveProxyConnections()

	udpSessionCount := 0
	udpNatMap.Range(func(key, value interface{}) bool {
		// 注意：这里 value 不一定.(*net.UDPConn)，可能是 TrackedConn
		if conn, ok := value.(net.Conn); ok {
			conn.Close()
			udpSessionCount++
		}
		udpNatMap.CompareAndDelete(key, value)
		return true
	})
	if udpSessionCount > 0 {
		zlog.Infof("%s [Core] Forcibly disconnected %d active UDP sessions", TAG, udpSessionCount)
	}

	udpgwSessionCount := 0
	udpgwMap.Range(func(key, value interface{}) bool {
		if conn, ok := value.(net.Conn); ok {
			conn.Close()
			udpgwSessionCount++
		}
		udpgwMap.CompareAndDelete(key, value)
		return true
	})
	if udpgwSessionCount > 0 {
		zlog.Infof("%s [Core] Forcibly disconnected %d UDPGW proxy sessions", TAG, udpgwSessionCount)
	}
	if engineServerDone != nil {
		<-engineServerDone
		engineServerDone = nil
	}

	zlog.Infof("%s [Core] All active SSH/Proxy connections destroyed", TAG)
}

const (
	autoSSHRetryBase = 3 * time.Second
	autoSSHRetryMax  = 60 * time.Second
)

// autoSSHRetryDelay returns a capped exponential delay for consecutive
// transient dial/disconnect failures. A successful connection resets the count.
func autoSSHRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := autoSSHRetryBase
	for i := 1; i < attempt && delay < autoSSHRetryMax; i++ {
		delay *= 2
	}
	if delay > autoSSHRetryMax {
		return autoSSHRetryMax
	}
	return delay
}

func waitRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func waitRetryOrNetworkChange(ctx context.Context, delay time.Duration) (wokeByNetwork bool, keepRunning bool) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-networkNotifyCh:
		networkResetPending.Store(false)
		return true, true
	case <-timer.C:
		return false, true
	}
}

// maintainKeepAlive 周期发送 SSH keepalive 并监视响应延迟；
// 心跳失败/超时立即关闭 client，交给 AutoSSH 循环重建连接。
func maintainKeepAlive(ctx context.Context, client *ssh.Client) {
	// 每 18 秒一次
	ticker := time.NewTicker(18 * time.Second)
	defer ticker.Stop()

	const keepAliveTimeout = 8 * time.Second
	timeoutTimer := time.NewTimer(keepAliveTimeout)
	timeoutTimer.Stop()
	defer timeoutTimer.Stop()

	type keepAliveResult struct {
		err      error
		duration time.Duration
	}

	for {
		select {
		case <-ctx.Done():
			// Close 掉 client 才能解除内层 goroutine 阻塞在 SendRequest 上的
			// 等待，否则引擎停止时该 goroutine 会一直挂到 TCP 层超时。
			retireActiveSSHClient(client)
			client.Close()
			return
		case <-ticker.C:
			resCh := make(chan keepAliveResult, 1)

			go func() {
				start := time.Now()
				// send SSH 心跳
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				duration := time.Since(start)

				resCh <- keepAliveResult{
					err:      err,
					duration: duration,
				}
			}()

			timeoutTimer.Reset(keepAliveTimeout)
			select {
			case <-ctx.Done():
				timeoutTimer.Stop()
				retireActiveSSHClient(client)
				client.Close()
				return

			case res := <-resCh:
				timeoutTimer.Stop()
				if res.err != nil {
					zlog.Warnf("%s [AutoSSH] ⚠️ Failed to send heartbeat: %v (Preparing to disconnect and rebuild)", TAG, res.err)
					retireActiveSSHClient(client)
					client.Close()
					return
				}
				zlog.Infof("%s [AutoSSH] 💓 Heartbeat normal | Latency: %dms", TAG, res.duration.Milliseconds())

			case <-timeoutTimer.C:
				zlog.Warnf("%s [AutoSSH] ⚠️ Heartbeat response timed out severely (suspected network freeze), forcibly cutting off and rebuilding", TAG)
				retireActiveSSHClient(client)
				client.Close()
				return
			}
		}
	}
}
