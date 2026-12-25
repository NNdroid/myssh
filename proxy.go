package myssh

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/txthinking/socks5"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/singleflight"
)

// 本文件持有引擎的包级共享状态与隧道注册表；职责划分：
//   - engine.go      引擎生命周期（startSshTProxy / stopSshTProxy / keepalive）
//   - socks5.go      SOCKS5 入站处理（TCP / UDP / DNS 劫持）
//   - ssh_client.go  SSH 拨号、主机密钥校验、握手信息缓存

const TAG = "[M]"

var (
	sshClient       *ssh.Client
	activeSSHConfig ProxyConfig // config paired with sshClient; guarded by mu
	socksServer     *socks5.Server
	mu              sync.Mutex
	globalConfig    atomic.Pointer[GlobalConfig]
	globalRouter    atomic.Pointer[GeoRouter]

	engineCancel      context.CancelFunc
	engineDone        chan struct{}
	engineServerDone  chan struct{}
	engineLifecycleMu sync.Mutex

	// engineCtxHolder 存当前引擎 ctx：Stop 时置换为 Background，让新建连接
	// 立即脱离旧引擎。用 atomic.Pointer[context.Context] 而非 atomic.Value：
	// 后者 Store 不同具体类型（*emptyCtx 与 *cancelCtx）会 inconsistent store panic。
	engineCtxHolder atomic.Pointer[context.Context]

	udpNatMap  sync.Map
	tcpConnMap sync.Map
	udpgwMap   sync.Map // client 侧 UDP session -> 承载 UDPGW 的 TCP 连接

	// 后台任务计数（替代 sync.WaitGroup）。WgWait 暴露给 Java 且可能长期阻塞，
	// 若在 Wait 尚未返回时下一次 Start/连接处理器又对同一 WaitGroup 执行
	// Add(1)（计数器 0→正），运行时会 panic：
	// "sync: WaitGroup is reused before previous Wait has returned"。
	// 互斥锁 + Cond 计数对任意 Add/Wait 交错都安全。
	taskMu    sync.Mutex
	taskCond  = sync.NewCond(&taskMu)
	liveTasks int

	// udpDialGroup 对同一 UDPGW sessionKey 的并发 Dial 去重：SOCKS5 UDP
	// 每包独立触发建连，并发 channel open 会让 SSH 服务端回复
	// "unexpected packet in response to channel open" 并断连。
	udpDialGroup singleflight.Group
)

// init 预置 globalConfig 为空值，防止 startSshTProxy 未先执行
// loadGlobalConfigFromJson 时，DNS 劫持等路径 globalConfig.Load() 拿到 nil 而 panic。
func init() {
	globalConfig.Store(&GlobalConfig{})
}

// Leave GOMAXPROCS to the runtime and the host's environment.

// currentEngineCtx 返回当前引擎 ctx；引擎未启动时返回 Background。
func currentEngineCtx() context.Context {
	if v := engineCtxHolder.Load(); v != nil {
		return *v
	}
	return context.Background()
}

// ----- tunnel 注册表 -----

type TunnelHandler func(ctx context.Context, cfg ProxyConfig, baseConn net.Conn) (net.Conn, error)

type TunnelProtocol struct {
	Network string        // 底层网络: "tcp", "udp", "custom"（协议自拨）, "none"
	Handler TunnelHandler // 隧道握手处理
	// SharedSocket 标记 handler 会把 baseConn 放进进程级缓存供多个会话复用
	// （目前仅 QUIC）。这类隧道的底层 socket 生命周期必须挂在引擎 ctx 上，
	// 而不是本次拨号的 ctx：否则延迟探测（6s ctx）或首个请求结束后 socket
	// 被关闭，缓存里的连接随之死亡，多流复用收益清零。
	SharedSocket bool
}

var (
	tunnelRegistry   = make(map[string]TunnelProtocol)
	tunnelRegistryMu sync.RWMutex
)

// RegisterTunnel 注册隧道实现。各 tunnel_*.go 在 init 中自注册；
// name 为配置名（如 "h2"/"grpc"），network 为底层网络需求，handler 为握手逻辑。
func RegisterTunnel(name string, network string, handler TunnelHandler) {
	registerTunnel(name, network, handler, false)
}

// RegisterSharedSocketTunnel 同 RegisterTunnel，但 handler 会把底层 socket
// 放入跨会话缓存（见 TunnelProtocol.SharedSocket）。
func RegisterSharedSocketTunnel(name string, network string, handler TunnelHandler) {
	registerTunnel(name, network, handler, true)
}

func registerTunnel(name string, network string, handler TunnelHandler, sharedSocket bool) {
	tunnelRegistryMu.Lock()
	tunnelRegistry[name] = TunnelProtocol{
		Network:      network,
		Handler:      handler,
		SharedSocket: sharedSocket,
	}
	tunnelRegistryMu.Unlock()
}

func unregisterTunnel(name string) {
	tunnelRegistryMu.Lock()
	delete(tunnelRegistry, name)
	tunnelRegistryMu.Unlock()
}

// GetTunnel 按名查找隧道协议；未注册时报错。
func GetTunnel(name string) (TunnelProtocol, error) {
	tunnelRegistryMu.RLock()
	proto, ok := tunnelRegistry[name]
	tunnelRegistryMu.RUnlock()
	if ok {
		return proto, nil
	}
	return TunnelProtocol{}, fmt.Errorf("unsupported tunnel type: %s", name)
}

// ----- 后台任务计数与连接清理 -----

// taskTrack / taskRelease 标记一个后台 goroutine 的存活期，供 wgWait 等待。
// 两者必须在同一 goroutine 内成对出现（Add 在启动 goroutine 前，Done 在其退出时）。
func taskTrack() {
	taskMu.Lock()
	liveTasks++
	taskMu.Unlock()
}

func taskRelease() {
	taskMu.Lock()
	liveTasks--
	if liveTasks == 0 {
		taskCond.Broadcast()
	}
	taskMu.Unlock()
}

// wgWait 阻塞直到当前全部后台任务退出。计数模型下，等待期间即使有任务
// 再次 track（如引擎重启），也只是延长等待，绝不会像 WaitGroup 复用那样 panic。
func wgWait() {
	zlog.Infof("%s [Core] Waiting for all background tasks to exit completely...", TAG)
	taskMu.Lock()
	for liveTasks > 0 {
		taskCond.Wait()
	}
	taskMu.Unlock()
	zlog.Infof("%s [Core] ✅ All background tasks safely cleaned up, program can exit safely", TAG)
}

func killActiveProxyConnections() {
	count := 0
	tcpConnMap.Range(func(key, value interface{}) bool {
		if conn, ok := value.(net.Conn); ok {
			conn.Close()
			count++
		}
		tcpConnMap.CompareAndDelete(key, value)
		return true
	})
	if count > 0 {
		zlog.Infof("%s [AutoSSH] 🧹 Cleaned up %d residual TCP proxy sessions due to disconnection", TAG, count)
	}
}

// isSSHConnectionLost 判断 error 是否意味着 SSH 连接已不可用。
// golang.org/x/crypto/ssh 在连接断开后 openChannel 会得到各种 wrapped 错误，
// 其中 channel open 收到意外回复时 err 链顶层是 <nil> 而消息以
// "unexpected packet in response to channel open" 开头，只能按消息匹配。
func isSSHConnectionLost(err error) bool {
	if err == nil {
		return false
	}
	if strings.Contains(err.Error(), "unexpected packet in response to channel open") {
		return true
	}
	return false
}

// retireActiveSSHClient removes a session from the reusable-session slot before
// its owner closes it. A concurrent latency probe can then distinguish a retired
// borrowed client from a still-current session and avoid reporting the close race
// as a node outage.
func retireActiveSSHClient(expected *ssh.Client) bool {
	if expected == nil {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if sshClient != expected {
		return false
	}
	sshClient = nil
	activeSSHConfig = ProxyConfig{}
	return true
}

// takeActiveSSHClient atomically withdraws and returns the current session.
func takeActiveSSHClient() *ssh.Client {
	mu.Lock()
	defer mu.Unlock()
	client := sshClient
	sshClient = nil
	activeSSHConfig = ProxyConfig{}
	return client
}

// triggerSSHReconnect 在 UDPGW 建连失败且判定 SSH 已断时，立即清空会话并
// 触发 AutoSSH 重连循环接管。
//
//	清理 udpgwMap/tcpConnMap，关闭 SSH client；AutoSSH 的 client.Wait() 随即返回进入重连。
func triggerSSHReconnectFor(expected *ssh.Client) {
	if !retireActiveSSHClient(expected) {
		return
	}
	// The owning AutoSSH loop cleans up before publishing a replacement.
	expected.Close()
}

func triggerSSHReconnect() {
	mu.Lock()
	client := sshClient
	sshClient = nil
	activeSSHConfig = ProxyConfig{}
	mu.Unlock()

	if client == nil {
		return
	}

	zlog.Warnf("%s [AutoSSH] 🔥 SSH connection lost during UDPGW tunnel establishment, forcing reconnect...", TAG)

	udpgwMap.Range(func(key, value interface{}) bool {
		if conn, ok := value.(net.Conn); ok {
			conn.Close()
		}
		udpgwMap.CompareAndDelete(key, value)
		return true
	})

	killActiveProxyConnections()

	client.Close()
}
