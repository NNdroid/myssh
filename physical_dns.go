package myssh

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
)

type physicalDNSServerSnapshot struct {
	servers []string
}

var (
	physicalDNSServers    atomic.Pointer[physicalDNSServerSnapshot]
	physicalDNSRequired   atomic.Bool
	physicalDNSRoundRobin atomic.Uint64
)

// SetPhysicalDnsServers installs the DNS servers advertised by Android's selected
// non-VPN Network. The list is read for every resolver dial so handovers take
// effect without rebuilding HTTP transports or tunnel clients.
func SetPhysicalDnsServers(csv string) {
	servers := make([]string, 0, 3)
	seen := make(map[string]struct{})
	for _, item := range strings.Split(csv, ",") {
		server := strings.TrimSpace(item)
		if server == "" {
			continue
		}
		ipText := server
		if zone := strings.LastIndex(ipText, "%"); zone >= 0 {
			ipText = ipText[:zone]
		}
		if net.ParseIP(strings.Trim(ipText, "[]")) == nil {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		servers = append(servers, server)
	}
	physicalDNSServers.Store(&physicalDNSServerSnapshot{servers: servers})
	zlog.Infof("%s [DNS-Network] physical DNS servers updated: count=%d required=%t", TAG, len(servers), physicalDNSRequired.Load())
}

func setPhysicalDNSRequired(required bool) {
	physicalDNSRequired.Store(required)
}

func physicalDNSAddress(fallback, network string) (string, error) {
	snapshot := physicalDNSServers.Load()
	if snapshot == nil || len(snapshot.servers) == 0 {
		if physicalDNSRequired.Load() {
			return "", fmt.Errorf("no DNS servers available on selected physical Network")
		}
		return fallback, nil
	}

	start := physicalDNSRoundRobin.Add(1) - 1
	wantIPv4 := strings.HasSuffix(network, "4")
	wantIPv6 := strings.HasSuffix(network, "6")
	for offset := uint64(0); offset < uint64(len(snapshot.servers)); offset++ {
		server := snapshot.servers[(start+offset)%uint64(len(snapshot.servers))]
		ipText := server
		if zone := strings.LastIndex(ipText, "%"); zone >= 0 {
			ipText = ipText[:zone]
		}
		ip := net.ParseIP(strings.Trim(ipText, "[]"))
		if ip == nil {
			continue
		}
		if (wantIPv4 && ip.To4() == nil) || (wantIPv6 && ip.To4() != nil) {
			continue
		}
		return net.JoinHostPort(server, "53"), nil
	}
	if physicalDNSRequired.Load() {
		return "", fmt.Errorf("no physical DNS server matches network %q", network)
	}
	return fallback, nil
}
