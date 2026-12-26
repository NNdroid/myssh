package myssh

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// ecmpRaceMaxCount caps concurrent TCP source-port race attempts for a
	// single tunnel dial to avoid excessive SYN bursts or rate limiting.
	ecmpRaceMaxCount = 16

	// Use the overlap of Linux/Android's default ip_local_port_range
	// (32768-60999) and the IANA/Windows/macOS dynamic range (49152-65535).
	// On collision, each attempt falls back immediately to OS-assigned port 0.
	ecmpRacePortMin = 49152
	ecmpRacePortMax = 60999
)

func shouldRaceTunnelTCP(cfg ProxyConfig, network string) bool {
	return cfg.EcmpRaceCount >= 2 && strings.HasPrefix(network, "tcp")
}

// pickDistinctEphemeralPorts selects count unique ephemeral source ports in
// [ecmpRacePortMin, ecmpRacePortMax]. Picking explicitly avoids Linux's
// inet_hash_connect same-parity (+2) stepping when sequential ephemeral ports
// are requested for the same destination tuple.
func pickDistinctEphemeralPorts(count int) []int {
	if count <= 0 {
		return nil
	}
	span := ecmpRacePortMax - ecmpRacePortMin + 1
	if count > span {
		count = span
	}
	ports := make([]int, 0, count)
	seen := make(map[int]struct{}, count)
	for len(ports) < count {
		p := ecmpRacePortMin + rand.IntN(span)
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}
	return ports
}

// withLocalPort clones base (preserving any desktop interface IP/Zone chosen by
// bindDevice) and overrides its TCP source port.
func withLocalPort(base net.Addr, port int) net.Addr {
	if port <= 0 {
		return base
	}
	if tcp, ok := base.(*net.TCPAddr); ok && tcp != nil {
		cloned := *tcp
		cloned.Port = port
		return &cloned
	}
	return &net.TCPAddr{Port: port}
}

// isLocalBindError reports whether err is a failure binding a chosen local
// source port (cross-platform: EADDRINUSE / WSAEADDRINUSE / EACCES /
// EADDRNOTAVAIL). Socket-protection failures are never treated as bind errors.
func isLocalBindError(err error) bool {
	if err == nil || errors.Is(err, errSocketProtectionFailed) {
		return false
	}
	var sysErr *os.SyscallError
	return errors.As(err, &sysErr) && sysErr.Syscall == "bind"
}

type ecmpRaceResult struct {
	conn    net.Conn
	err     error
	attempt int
	port    int
}

// dialTCPRace opens count concurrent TCP connections with distinct ephemeral
// source ports to address and returns the first one to complete the TCP
// handshake. All other in-flight attempts are canceled immediately, and any
// losing connection that finishes racing is closed without leaking.
func dialTCPRace(ctx context.Context, baseDialer *net.Dialer, network, address string, count int) (net.Conn, error) {
	if count < 2 {
		return baseDialer.DialContext(ctx, network, address)
	}
	if count > ecmpRaceMaxCount {
		count = ecmpRaceMaxCount
	}

	started := time.Now()
	ports := pickDistinctEphemeralPorts(count)
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	zlog.Debugf("%s [ECMP-Race] Starting TCP source-port race: attempts=%d network=%s target=%s ports=%v",
		TAG, len(ports), network, address, ports)

	resCh := make(chan ecmpRaceResult, len(ports))
	var claimed atomic.Bool
	var protectFailed atomic.Bool

	for i, port := range ports {
		go func(idx, srcPort int) {
			attemptDialer := *baseDialer
			attemptDialer.LocalAddr = withLocalPort(baseDialer.LocalAddr, srcPort)

			conn, err := attemptDialer.DialContext(raceCtx, network, address)
			if err != nil && isLocalBindError(err) && raceCtx.Err() == nil {
				zlog.Debugf("%s [ECMP-Race] attempt=%d/%d port=%d bind failed (%v); falling back to OS ephemeral port",
					TAG, idx+1, len(ports), srcPort, err)
				fallbackDialer := *baseDialer
				srcPort = 0
				conn, err = fallbackDialer.DialContext(raceCtx, network, address)
			}

			if err != nil {
				if errors.Is(err, errSocketProtectionFailed) {
					protectFailed.Store(true)
					cancel()
				}
				resCh <- ecmpRaceResult{err: err, attempt: idx + 1, port: srcPort}
				return
			}

			if protectFailed.Load() || !claimed.CompareAndSwap(false, true) {
				_ = conn.Close()
				resCh <- ecmpRaceResult{err: context.Canceled, attempt: idx + 1, port: srcPort}
				return
			}

			cancel()
			resCh <- ecmpRaceResult{conn: conn, attempt: idx + 1, port: srcPort}
		}(i, port)
	}

	var (
		firstErr   error
		protectErr error
		winner     net.Conn
		winnerIdx  int
		winnerPort int
	)

	for range len(ports) {
		res := <-resCh
		if res.conn != nil {
			if protectErr != nil || protectFailed.Load() {
				_ = res.conn.Close()
				continue
			}
			if winner == nil {
				winner = res.conn
				winnerIdx = res.attempt
				winnerPort = res.port
				// Winner is ready and losing attempts are already canceled;
				// return immediately so slow losers never stall dialing.
				zlog.Infof("%s [ECMP-Race] Winner selected: attempt=%d/%d requested_port=%d local=%s remote=%s elapsed_ms=%d",
					TAG, winnerIdx, len(ports), winnerPort, winner.LocalAddr(), winner.RemoteAddr(), time.Since(started).Milliseconds())
				return winner, nil
			}
			_ = res.conn.Close()
			continue
		}
		if res.err != nil {
			if errors.Is(res.err, errSocketProtectionFailed) && protectErr == nil {
				protectErr = res.err
			} else if firstErr == nil {
				firstErr = res.err
			}
		}
	}

	if protectErr != nil {
		return nil, protectErr
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, context.Canceled
}
