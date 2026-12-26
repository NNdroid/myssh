//go:build linux && !android

package myssh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type tproxyServer struct {
	ctx    context.Context
	cancel context.CancelFunc
	cfg    ProxyConfig
	ncfg   normalizedTProxyConfig
	tcpLn  net.Listener
	udpLn  *net.UDPConn
	wg     sync.WaitGroup
}

func fillPlatformTProxyStatus(st *TProxyStatus) {
	st.IsRoot = os.Geteuid() == 0
	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		st.IPForwardV4 = strings.TrimSpace(string(data)) == "1"
	}
	// Best-effort rule detection without failing when lacking CAP_NET_ADMIN.
	if st.HasNft {
		if out, err := exec.Command("nft", "list", "table", "inet", "myssh_tproxy").Output(); err == nil && len(out) > 0 {
			st.RuleDetected = true
			return
		}
	}
	if st.HasIptables {
		if out, err := exec.Command("iptables", "-t", "mangle", "-S", "MYSSH_TPROXY").Output(); err == nil && len(out) > 0 {
			st.RuleDetected = true
		}
	}
}

func tproxySocketControl(isUDP bool, isV6 bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var operr error
		if err := c.Control(func(fd uintptr) {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				operr = fmt.Errorf("SO_REUSEADDR: %w", err)
				return
			}
			if isV6 {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
					operr = fmt.Errorf("IPV6_TRANSPARENT: %w", err)
					return
				}
				if isUDP {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1); err != nil {
						operr = fmt.Errorf("IPV6_RECVORIGDSTADDR: %w", err)
						return
					}
				}
			} else {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					operr = fmt.Errorf("IP_TRANSPARENT: %w", err)
					return
				}
				if isUDP {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); err != nil {
						operr = fmt.Errorf("IP_RECVORIGDSTADDR: %w", err)
						return
					}
				}
			}
		}); err != nil {
			return err
		}
		return operr
	}
}

func startTProxyServer(parentCtx context.Context, cfg ProxyConfig) (*tproxyServer, error) {
	ncfg, err := normalizeTProxyConfig(cfg)
	if err != nil {
		setTProxyRuntimeStatus(false, ncfg, err.Error())
		return nil, err
	}

	tcpNetwork, udpNetwork := "tcp4", "udp4"
	if ncfg.IsV6 {
		tcpNetwork, udpNetwork = "tcp6", "udp6"
	}

	tcpLC := net.ListenConfig{Control: tproxySocketControl(false, ncfg.IsV6)}
	tcpLn, err := tcpLC.Listen(parentCtx, tcpNetwork, ncfg.Addr)
	if err != nil {
		setTProxyRuntimeStatus(false, ncfg, err.Error())
		return nil, fmt.Errorf("TProxy TCP listen on %s failed (requires CAP_NET_ADMIN/root): %w", ncfg.Addr, err)
	}

	udpLC := net.ListenConfig{Control: tproxySocketControl(true, ncfg.IsV6)}
	pc, err := udpLC.ListenPacket(parentCtx, udpNetwork, ncfg.Addr)
	if err != nil {
		_ = tcpLn.Close()
		setTProxyRuntimeStatus(false, ncfg, err.Error())
		return nil, fmt.Errorf("TProxy UDP listen on %s failed (requires CAP_NET_ADMIN/root): %w", ncfg.Addr, err)
	}
	udpLn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		_ = tcpLn.Close()
		err = fmt.Errorf("TProxy UDP listener returned %T, want *net.UDPConn", pc)
		setTProxyRuntimeStatus(false, ncfg, err.Error())
		return nil, err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s := &tproxyServer{
		ctx:    ctx,
		cancel: cancel,
		cfg:    cfg,
		ncfg:   ncfg,
		tcpLn:  tcpLn,
		udpLn:  udpLn,
	}

	setTProxyRuntimeStatus(true, ncfg, "")
	s.wg.Add(2)
	go s.serveTCP()
	go s.serveUDP()
	zlog.Infof("%s [TProxy] 🚀 Transparent proxy started: addr=%s mark=%d table=%d mode=%s",
		TAG, ncfg.Addr, ncfg.Mark, ncfg.Table, ncfg.Mode)
	return s, nil
}

func (s *tproxyServer) stop() {
	s.cancel()
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.udpLn != nil {
		_ = s.udpLn.Close()
	}
	s.wg.Wait()
	setTProxyRuntimeStatus(false, s.ncfg, "")
	zlog.Infof("%s [TProxy] 🛑 Transparent proxy stopped: %s", TAG, s.ncfg.Addr)
}

func (s *tproxyServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			zlog.Warnf("%s [TProxy-TCP] Accept error: %v", TAG, err)
			continue
		}
		tcpConn, ok := conn.(*net.TCPConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		taskTrack()
		go func() {
			defer taskRelease()
			defer tcpConn.Close()
			s.handleTCPConn(tcpConn)
		}()
	}
}

func (s *tproxyServer) handleTCPConn(c *net.TCPConn) {
	if s.ctx.Err() != nil {
		return
	}
	target := c.LocalAddr().String()
	connKey := c.RemoteAddr().String() + "->tproxy:" + target
	tcpConnMap.Store(connKey, c)
	defer tcpConnMap.CompareAndDelete(connKey, c)

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return
	}
	originalHost := host
	effectiveHost := host
	if _, literal := parseIPLiteral(host); literal {
		if domain, ok := recoverDomainFromDNSCache(host); ok {
			effectiveHost = domain
		}
	}

	route := classifyOutboundRoute(effectiveHost)
	mu.Lock()
	client := sshClient
	mu.Unlock()

	remote, winner, dialErr := unifiedTCPDial(s.ctx, s.cfg, client, effectiveHost, port, route, originalHost)
	if dialErr != nil {
		if Debug {
			zlog.Debugf("%s [TProxy-TCP] dial failed target=%s effective=%s err=%v", TAG, target, effectiveHost, dialErr)
		}
		return
	}
	if Debug {
		routeName := "PROXY"
		if route.isDirect {
			routeName = "DIRECT"
		}
		zlog.Debugf("%s [TProxy-TCP] %s target=%s effective=%s winner=%s", TAG, routeName, target, effectiveHost, winner)
	}

	remote = WrapConn(remote, target, route.isDirect)
	defer remote.Close()
	relayBidirectional(s.ctx, c, remote, route.isDirect)
}

func parseOrigDstAddr(oob []byte) (*net.UDPAddr, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	for _, msg := range msgs {
		if msg.Header.Level == unix.SOL_IP && msg.Header.Type == unix.IP_ORIGDSTADDR && len(msg.Data) >= 8 {
			port := int(binary.BigEndian.Uint16(msg.Data[2:4]))
			ip := net.IPv4(msg.Data[4], msg.Data[5], msg.Data[6], msg.Data[7])
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
		if msg.Header.Level == unix.SOL_IPV6 && msg.Header.Type == unix.IPV6_ORIGDSTADDR && len(msg.Data) >= 24 {
			port := int(binary.BigEndian.Uint16(msg.Data[2:4]))
			ip := make(net.IP, net.IPv6len)
			copy(ip, msg.Data[8:24])
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
	}
	return nil, errors.New("missing IP_ORIGDSTADDR/IPV6_ORIGDSTADDR control message")
}

// sendTransparentUDP replies to clientAddr using origDst as the spoofed source address.
func sendTransparentUDP(origDst, clientAddr *net.UDPAddr, payload []byte) error {
	isV6 := origDst.IP.To4() == nil
	network := "udp4"
	if isV6 {
		network = "udp6"
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var operr error
			if err := c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					operr = err
					return
				}
				if isV6 {
					operr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
				} else {
					operr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
				}
			}); err != nil {
				return err
			}
			return operr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, origDst.String())
	if err != nil {
		return err
	}
	defer pc.Close()
	_, err = pc.WriteTo(payload, clientAddr)
	return err
}

func (s *tproxyServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	oob := make([]byte, 1024)

	baseHandler := &SshProxyHandler{
		ctx:          s.ctx,
		cfg:          s.cfg,
		UdpgwAddr:    s.cfg.UdpgwAddr,
		UdpgwVersion: s.cfg.UdpgwVersion,
	}

	for {
		n, oobn, _, clientAddr, err := s.udpLn.ReadMsgUDP(buf, oob)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			zlog.Warnf("%s [TProxy-UDP] ReadMsgUDP error: %v", TAG, err)
			continue
		}
		if n == 0 || clientAddr == nil {
			continue
		}
		origDst, err := parseOrigDstAddr(oob[:oobn])
		if err != nil {
			if Debug {
				zlog.Debugf("%s [TProxy-UDP] failed to parse original dst: %v", TAG, err)
			}
			continue
		}
		// Match SOCKS5 UDP policy: drop QUIC (UDP 443) so clients fall back to TCP.
		if origDst.Port == 443 {
			continue
		}
		if udpHandleInFlight.Add(1) > udpHandleMaxInFlight {
			udpHandleInFlight.Add(-1)
			continue
		}

		payload := make([]byte, n)
		copy(payload, buf[:n])
		clientCopy := &net.UDPAddr{IP: append(net.IP(nil), clientAddr.IP...), Port: clientAddr.Port, Zone: clientAddr.Zone}
		taskTrack()
		go func() {
			defer taskRelease()
			defer udpHandleInFlight.Add(-1)
			s.handleUDPPacket(baseHandler, clientCopy, origDst, payload)
		}()
	}
}

func (s *tproxyServer) handleUDPPacket(h *SshProxyHandler, clientAddr, origDst *net.UDPAddr, payload []byte) {
	if s.ctx.Err() != nil {
		return
	}
	targetHost := origDst.IP.String()
	targetAddrStr := net.JoinHostPort(targetHost, strconv.Itoa(origDst.Port))

	if origDst.Port == 53 {
		if reply, handled, err := interceptedDNSReply(payload); handled {
			if err == nil {
				_ = sendTransparentUDP(origDst, clientAddr, reply)
			}
			return
		}
	}

	isDirect := false
	dialHost := targetHost
	if gr := globalRouter.Load(); gr != nil {
		res := gr.ShouldDirect(targetHost)
		isDirect = res.IsDirect
		dialHost = res.DialHost
	}

	if isDirect {
		directTarget := targetAddrStr
		if dialHost != targetHost {
			directTarget = net.JoinHostPort(dialHost, strconv.Itoa(origDst.Port))
		}
		sessionKey := "tproxy:" + clientAddr.String() + "<->" + directTarget
		var uc net.Conn
		if val, ok := udpNatMap.Load(sessionKey); ok {
			uc = val.(net.Conn)
		} else {
			rawConn, err := dialProtected(s.ctx, s.cfg, "udp", directTarget, 5*time.Second)
			if err != nil {
				logDirectDialFailure(directTarget, err)
				return
			}
			uc, err = h.newUDPSession(WrapConnWithProtocol(rawConn, directTarget, "udp", true))
			if err != nil {
				return
			}
			actual, loaded, err := h.publishSession(&udpNatMap, sessionKey, uc, nil)
			if err != nil {
				return
			}
			if loaded {
				_ = uc.Close()
				uc = actual
			} else {
				s.startUDPDownlink(&udpNatMap, sessionKey, uc, clientAddr, origDst)
			}
		}
		if _, err := uc.Write(payload); err != nil {
			_ = uc.Close()
			udpNatMap.CompareAndDelete(sessionKey, uc)
		}
		return
	}

	if s.cfg.UdpgwAddr == "" {
		return
	}
	sessionKey := "tproxy:" + clientAddr.String() + "<->" + targetAddrStr
	var uConn net.Conn
	if val, ok := udpgwMap.Load(sessionKey); ok {
		uConn = val.(net.Conn)
	} else {
		result, derr, _ := udpDialGroup.Do(sessionKey, func() (interface{}, error) {
			if existing, ok := udpgwMap.Load(sessionKey); ok {
				return existing.(net.Conn), nil
			}
			mu.Lock()
			client := sshClient
			mu.Unlock()
			if client == nil {
				return nil, fmt.Errorf("ssh client not ready")
			}
			var dconn net.Conn
			var err error
			if s.cfg.UdpgwVersion == "badvpn" {
				dconn, err = dialBadvpnUdpgw(s.ctx, client, s.cfg.UdpgwAddr, targetAddrStr)
			} else {
				dconn, err = dialTun2proxyUdpgw(s.ctx, client, s.cfg.UdpgwAddr, targetAddrStr)
			}
			if err != nil {
				return nil, err
			}
			dconn, err = h.newUDPSession(WrapConnWithProtocol(dconn, fmt.Sprintf("UDPGW->%s", targetAddrStr), "udp", false))
			if err != nil {
				return nil, err
			}
			actual, loaded, publishErr := h.publishSession(&udpgwMap, sessionKey, dconn, func() bool { return sshClient == client })
			if publishErr != nil {
				return nil, publishErr
			}
			if loaded {
				_ = dconn.Close()
				return actual, nil
			}
			s.startUDPDownlink(&udpgwMap, sessionKey, dconn, clientAddr, origDst)
			return dconn, nil
		})
		if derr != nil {
			if Debug {
				zlog.Debugf("%s [TProxy-UDP] UDPGW dial failed target=%s err=%v", TAG, targetAddrStr, derr)
			}
			return
		}
		uConn = result.(net.Conn)
	}
	if _, err := uConn.Write(payload); err != nil {
		_ = uConn.Close()
		udpgwMap.CompareAndDelete(sessionKey, uConn)
	}
}

func (s *tproxyServer) startUDPDownlink(m *sync.Map, sessionKey string, conn net.Conn, clientAddr, origDst *net.UDPAddr) {
	taskTrack()
	go func() {
		defer taskRelease()
		defer conn.Close()
		defer m.CompareAndDelete(sessionKey, conn)

		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if sendErr := sendTransparentUDP(origDst, clientAddr, buf[:n]); sendErr != nil && Debug {
					zlog.Debugf("%s [TProxy-UDP] downlink reply failed %s -> %s: %v", TAG, origDst, clientAddr, sendErr)
				}
			}
			if err != nil {
				return
			}
		}
	}()
}
