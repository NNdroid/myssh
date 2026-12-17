package myssh

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// resolveUdpgwTargetIP prefers cached IPv4 over IPv6, then falls back to DNS resolution
// so both Badvpn and Tun2Proxy UDPGW share consistent local cache and fallback order.
func resolveUdpgwTargetIP(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	ips := GetCachedIPs(host)
	for _, candidate := range ips {
		if candidate.To4() != nil {
			return candidate
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	if ip := ResolveOne(host, dns.TypeA); ip != nil {
		return ip
	}
	return ResolveOne(host, dns.TypeAAAA)
}

func waitUdpgwClosedOr(closed <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-closed:
		return false
	case <-timer.C:
		return true
	}
}

// runUdpgwKeepAlive drives the initial keepalive handshake and periodic 15s keepalive
// / 45s inactivity watchdog shared by both Badvpn and Tun2Proxy UDPGW connections.
func runUdpgwKeepAlive(tag string, closed <-chan struct{}, lastActive *atomic.Int64, sendKeepalive func() error, closeConn func()) {
	var initialErr error
	for i := 0; i < 3; i++ {
		if !waitUdpgwClosedOr(closed, time.Duration(i+1)*100*time.Millisecond) {
			return
		}
		initialErr = sendKeepalive()
		if initialErr == nil {
			break
		}
		if Debug {
			zlog.Warnf("%s [%s] ⚠️ Initial Keepalive attempt %d failed: %v", TAG, tag, i+1, initialErr)
		}
	}

	if initialErr != nil {
		select {
		case <-closed:
			return
		default:
		}
		zlog.Errorf("%s [%s] ❌ Failed to send initial Keepalive after retries: %v", TAG, tag, initialErr)
		closeConn()
		return
	}

	if Debug {
		zlog.Debugf("%s [%s] 🚀 Initial Keepalive sent successfully", TAG, tag)
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
		case <-closed:
			return
		}

		if time.Now().Unix()-lastActive.Load() > 45 {
			zlog.Errorf("%s [%s] ❌ Server heartbeat timeout (45s), connection dead", TAG, tag)
			closeConn()
			return
		}

		if err := sendKeepalive(); err != nil {
			select {
			case <-closed:
				return
			default:
			}
			zlog.Errorf("%s [%s] ❌ Failed to write Keepalive: %v", TAG, tag, err)
			closeConn()
			return
		}
	}
}

// readUdpgwFrame 读取「2 字节帧长前缀 + 帧体」一帧到 bodyBuf，返回帧体长度。
// tun2proxy 用大端、badvpn 用小端，由 byteOrder 决定。
//
// 主动关闭（closed 广播）后返回 io.EOF 而不是底层读错误：停机/会话清理时
// Close 会立刻解除阻塞在管道上的 Read，把那次返回当 ERROR 刷日志，会把正常
// 清理淹没成故障现场——两份协议实现曾在这里漂移（badvpn 侧漏了该抑制），
// 抽成公共 helper 统一语义。
//
// 帧长超出 bodyBuf 容量时报错（协议上限 65535，异常包按错误处理触发上层
// 重建会话，防 OOM）。pLen==0 不在这里处理，由调用方按各自协议语义跳过。
func readUdpgwFrame(c net.Conn, closed <-chan struct{}, bodyBuf []byte, byteOrder binary.ByteOrder) (int, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		select {
		case <-closed:
			return 0, io.EOF
		default:
		}
		zlog.Errorf("%s [UDPGW-Frame] ❌ Read length prefix failed: %v", TAG, err)
		return 0, err
	}
	pLen := int(byteOrder.Uint16(lenBuf[:]))
	if pLen > len(bodyBuf) {
		return 0, fmt.Errorf("udpgw frame too large: %d (buffer %d)", pLen, len(bodyBuf))
	}
	if _, err := io.ReadFull(c, bodyBuf[:pLen]); err != nil {
		select {
		case <-closed:
			return 0, io.EOF
		default:
		}
		zlog.Errorf("%s [UDPGW-Frame] ❌ Read frame body (%d bytes) failed: %v", TAG, pLen, err)
		return 0, err
	}
	return pLen, nil
}
