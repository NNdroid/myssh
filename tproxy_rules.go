package myssh

import (
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	defaultTProxyAddr  = "127.0.0.1:12345"
	defaultTProxyMark  = 255
	defaultTProxyTable = 100
	defaultTProxyMode  = "all"
)

var (
	// globalTProxyMark keeps the active Linux TProxy SO_MARK so auxiliary
	// outbound sockets created with an empty ProxyConfig (DNS, geo download,
	// IPv6 egress probe) also bypass the host TProxy rules and never loop.
	globalTProxyMark atomic.Int64

	tproxyStateMu      sync.RWMutex
	tproxyRunning      bool
	tproxyActiveAddr   string
	tproxyActiveMark   int
	tproxyActiveTable  int
	tproxyActiveMode   string
	tproxyLastError    string
	activeTProxyServer *tproxyServer
)

// effectiveTProxyMark resolves the SO_MARK to attach to outbound Linux sockets.
func effectiveTProxyMark(cfg ProxyConfig) int {
	if cfg.TproxyEnabled {
		if cfg.TproxyMark > 0 {
			return cfg.TproxyMark
		}
		return defaultTProxyMark
	}
	return int(globalTProxyMark.Load())
}

type normalizedTProxyConfig struct {
	Addr  string
	Host  string
	Port  int
	Mark  int
	Table int
	Mode  string
	IsV6  bool
}

func normalizeTProxyConfig(cfg ProxyConfig) (normalizedTProxyConfig, error) {
	addr := strings.TrimSpace(cfg.TproxyAddr)
	if addr == "" {
		addr = defaultTProxyAddr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return normalizedTProxyConfig{}, fmt.Errorf("invalid tproxy_addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return normalizedTProxyConfig{}, fmt.Errorf("invalid tproxy_addr port %q", portStr)
	}
	mark := cfg.TproxyMark
	if mark <= 0 {
		mark = defaultTProxyMark
	}
	table := cfg.TproxyTable
	if table <= 0 {
		table = defaultTProxyTable
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.TproxyMode))
	if mode == "" {
		mode = defaultTProxyMode
	}
	if mode != "all" && mode != "lan" && mode != "local" {
		return normalizedTProxyConfig{}, fmt.Errorf("tproxy_mode must be one of: all, lan, local (got %q)", cfg.TproxyMode)
	}
	ip := net.ParseIP(host)
	isV6 := ip != nil && ip.To4() == nil
	return normalizedTProxyConfig{
		Addr:  addr,
		Host:  host,
		Port:  port,
		Mark:  mark,
		Table: table,
		Mode:  mode,
		IsV6:  isV6,
	}, nil
}

// TProxyStatus describes platform capability, runtime status, and host checks.
type TProxyStatus struct {
	Supported    bool   `json:"supported"`
	OS           string `json:"os"`
	Running      bool   `json:"running"`
	ListenAddr   string `json:"listenAddr"`
	Mark         int    `json:"mark"`
	Table        int    `json:"table"`
	Mode         string `json:"mode"`
	IsRoot       bool   `json:"isRoot"`
	HasNft       bool   `json:"hasNft"`
	HasIptables  bool   `json:"hasIptables"`
	HasIP        bool   `json:"hasIp"`
	IPForwardV4  bool   `json:"ipForwardV4"`
	RuleDetected bool   `json:"ruleDetected"`
	LastError    string `json:"lastError"`
}

// TProxyRules holds copy-paste-ready nftables and iptables scripts.
type TProxyRules struct {
	Addr        string `json:"addr"`
	Port        int    `json:"port"`
	Mark        int    `json:"mark"`
	Table       int    `json:"table"`
	Mode        string `json:"mode"`
	NftSetup    string `json:"nftSetup"`
	NftCleanup  string `json:"nftCleanup"`
	IptSetup    string `json:"iptSetup"`
	IptCleanup  string `json:"iptCleanup"`
	RoutingNote string `json:"routingNote"`
}

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func setTProxyRuntimeStatus(running bool, ncfg normalizedTProxyConfig, errMsg string) {
	tproxyStateMu.Lock()
	tproxyRunning = running
	tproxyActiveAddr = ncfg.Addr
	tproxyActiveMark = ncfg.Mark
	tproxyActiveTable = ncfg.Table
	tproxyActiveMode = ncfg.Mode
	tproxyLastError = errMsg
	tproxyStateMu.Unlock()
}

// GetTProxyStatus returns current TProxy runtime and host readiness info.
func GetTProxyStatus() TProxyStatus {
	tproxyStateMu.RLock()
	st := TProxyStatus{
		Supported:  runtime.GOOS == "linux",
		OS:         runtime.GOOS,
		Running:    tproxyRunning,
		ListenAddr: tproxyActiveAddr,
		Mark:       tproxyActiveMark,
		Table:      tproxyActiveTable,
		Mode:       tproxyActiveMode,
		LastError:  tproxyLastError,
	}
	tproxyStateMu.RUnlock()

	if st.ListenAddr == "" {
		st.ListenAddr = defaultTProxyAddr
	}
	if st.Mark == 0 {
		st.Mark = defaultTProxyMark
	}
	if st.Table == 0 {
		st.Table = defaultTProxyTable
	}
	if st.Mode == "" {
		st.Mode = defaultTProxyMode
	}
	st.HasNft = hasCommand("nft")
	st.HasIptables = hasCommand("iptables")
	st.HasIP = hasCommand("ip")
	fillPlatformTProxyStatus(&st)
	return st
}

// GetTProxyStatusJSON returns JSON-encoded TProxyStatus for Web/FFI callers.
func GetTProxyStatusJSON() string {
	b, _ := json.Marshal(GetTProxyStatus())
	return string(b)
}

// BuildTProxyRules generates nftables and iptables setup/cleanup templates.
func BuildTProxyRules(cfg ProxyConfig) (TProxyRules, error) {
	ncfg, err := normalizeTProxyConfig(cfg)
	if err != nil {
		return TProxyRules{}, err
	}
	port := ncfg.Port
	mark := ncfg.Mark
	table := ncfg.Table

	nftLocalChain := ""
	if ncfg.Mode == "all" || ncfg.Mode == "local" {
		nftLocalChain = fmt.Sprintf(`
  chain output {
    type route hook output priority mangle; policy accept;
    meta mark %d return
    ip daddr @reserved return
    meta l4proto { tcp, udp } meta mark set %d
  }`, mark, mark)
	}

	nftPrerouting := ""
	if ncfg.Mode == "all" || ncfg.Mode == "lan" {
		nftPrerouting = fmt.Sprintf(`
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    ip daddr @reserved return
    meta l4proto tcp tproxy to :%d meta mark set %d accept
    meta l4proto udp tproxy to :%d meta mark set %d accept
  }`, port, mark, port, mark)
	} else {
		nftPrerouting = fmt.Sprintf(`
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname != "lo" return
    ip daddr @reserved return
    meta l4proto tcp tproxy to :%d meta mark set %d accept
    meta l4proto udp tproxy to :%d meta mark set %d accept
  }`, port, mark, port, mark)
	}

	nftSetup := fmt.Sprintf(`# 1. Policy routing for TProxy marked packets
ip rule add fwmark %d table %d
ip route add local 0.0.0.0/0 dev lo table %d
sysctl -w net.ipv4.ip_forward=1

# 2. nftables table (mode=%s, listen=%s)
nft -f - <<'EOF'
table inet myssh_tproxy {
  set reserved {
    type ipv4_addr
    flags interval
    elements = {
      0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
      169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
      224.0.0.0/4, 240.0.0.0/4
    }
  }%s%s
}
EOF`, mark, table, table, ncfg.Mode, ncfg.Addr, nftPrerouting, nftLocalChain)

	nftCleanup := fmt.Sprintf(`nft delete table inet myssh_tproxy 2>/dev/null || true
ip route del local 0.0.0.0/0 dev lo table %d 2>/dev/null || true
ip rule del fwmark %d table %d 2>/dev/null || true`, table, mark, table)

	iptOutput := ""
	if ncfg.Mode == "all" || ncfg.Mode == "local" {
		iptOutput = fmt.Sprintf(`
iptables -t mangle -N MYSSH_OUTPUT
iptables -t mangle -A MYSSH_OUTPUT -m mark --mark %d -j RETURN
iptables -t mangle -A MYSSH_OUTPUT -d 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4 -j RETURN
iptables -t mangle -A MYSSH_OUTPUT -p tcp -j MARK --set-mark %d
iptables -t mangle -A MYSSH_OUTPUT -p udp -j MARK --set-mark %d
iptables -t mangle -A OUTPUT -j MYSSH_OUTPUT`, mark, mark, mark)
	}

	iptPreroutingScope := ""
	if ncfg.Mode == "local" {
		iptPreroutingScope = " -i lo"
	}

	iptSetup := fmt.Sprintf(`# 1. Policy routing for TProxy marked packets
ip rule add fwmark %d table %d
ip route add local 0.0.0.0/0 dev lo table %d
sysctl -w net.ipv4.ip_forward=1

# 2. iptables mangle rules (mode=%s, listen=%s)
iptables -t mangle -N MYSSH_TPROXY
iptables -t mangle -A MYSSH_TPROXY -d 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4 -j RETURN
iptables -t mangle -A MYSSH_TPROXY -p tcp -j TPROXY --tproxy-mark %d/%d --on-port %d
iptables -t mangle -A MYSSH_TPROXY -p udp -j TPROXY --tproxy-mark %d/%d --on-port %d
iptables -t mangle -A PREROUTING%s -j MYSSH_TPROXY%s`,
		mark, table, table, ncfg.Mode, ncfg.Addr,
		mark, mark, port, mark, mark, port,
		iptPreroutingScope, iptOutput)

	iptCleanup := fmt.Sprintf(`iptables -t mangle -D PREROUTING -j MYSSH_TPROXY 2>/dev/null || true
iptables -t mangle -D PREROUTING -i lo -j MYSSH_TPROXY 2>/dev/null || true
iptables -t mangle -F MYSSH_TPROXY 2>/dev/null || true
iptables -t mangle -X MYSSH_TPROXY 2>/dev/null || true
iptables -t mangle -D OUTPUT -j MYSSH_OUTPUT 2>/dev/null || true
iptables -t mangle -F MYSSH_OUTPUT 2>/dev/null || true
iptables -t mangle -X MYSSH_OUTPUT 2>/dev/null || true
ip route del local 0.0.0.0/0 dev lo table %d 2>/dev/null || true
ip rule del fwmark %d table %d 2>/dev/null || true`, table, mark, table)

	note := fmt.Sprintf("Run as root (or CAP_NET_ADMIN). All myssh outbound sockets carry SO_MARK=%d to avoid routing loops.", mark)
	if ncfg.Mode == "lan" {
		note += " Mode=lan captures forwarded LAN traffic only (gateway/router mode)."
	} else if ncfg.Mode == "local" {
		note += " Mode=local captures host-originated traffic only via OUTPUT reroute."
	}

	return TProxyRules{
		Addr:        ncfg.Addr,
		Port:        port,
		Mark:        mark,
		Table:       table,
		Mode:        ncfg.Mode,
		NftSetup:    nftSetup,
		NftCleanup:  nftCleanup,
		IptSetup:    iptSetup,
		IptCleanup:  iptCleanup,
		RoutingNote: note,
	}, nil
}

// BuildTProxyRulesJSON parses configJson and returns JSON-encoded TProxyRules.
func BuildTProxyRulesJSON(configJson string) string {
	var cfg ProxyConfig
	if strings.TrimSpace(configJson) != "" {
		if err := json.Unmarshal([]byte(configJson), &cfg); err != nil {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			return string(b)
		}
	}
	rules, err := BuildTProxyRules(cfg)
	if err != nil {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		return string(b)
	}
	b, _ := json.Marshal(rules)
	return string(b)
}
