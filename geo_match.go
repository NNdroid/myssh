package myssh

import (
	"encoding/json"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type geoTagRouterCacheEntry struct {
	size    int64
	modTime time.Time
	router  *GeoRouter
}

var geoTagRouterCache = struct {
	sync.Mutex
	entries map[string]geoTagRouterCacheEntry
}{entries: make(map[string]geoTagRouterCacheEntry)}

// geoTagRouter returns a read-only router containing exactly one configured
// tag. The cache is invalidated by file size/mtime, matching the rule reload
// lifecycle. It is intentionally lazy: the active-connection view only builds
// indexes for tags the user actually configured, not every tag in the database.
func geoTagRouter(kind, path, tag string) *GeoRouter {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(tag) == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}

	key := kind + "\x00" + path + "\x00" + strings.ToLower(tag)
	geoTagRouterCache.Lock()
	defer geoTagRouterCache.Unlock()

	if cached, ok := geoTagRouterCache.entries[key]; ok &&
		cached.size == info.Size() && cached.modTime.Equal(info.ModTime()) {
		return cached.router
	}

	router := newGeoRouter()
	switch kind {
	case "site":
		if _, err := router.LoadGeoSite(path, []string{tag}); err != nil {
			return nil
		}
	case "ip":
		if _, err := router.LoadGeoIP(path, []string{tag}); err != nil {
			return nil
		}
	default:
		return nil
	}

	// Configured tag lists are normally small. Keep a hard cap in case a
	// malformed or externally supplied config contains an excessive number.
	if len(geoTagRouterCache.entries) >= 512 {
		geoTagRouterCache.entries = make(map[string]geoTagRouterCacheEntry)
	}
	geoTagRouterCache.entries[key] = geoTagRouterCacheEntry{
		size: info.Size(), modTime: info.ModTime(), router: router,
	}
	return router
}

type geoMatchExport struct {
	GeoSiteTags []string `json:"geosite_tags"`
	GeoIPTags   []string `json:"geoip_tags"`
	ResolvedIP  string   `json:"resolved_ip"`
}

// GetGeoMatchJSON reports the configured GeoSite/GeoIP routing tags that
// match a target. It never performs DNS: for a domain, GeoIP matching uses
// only IPs already present in the engine's DNS/route cache. GeoSite and GeoIP
// tags are checked individually so the returned labels are not inferred from
// a broad "some rule matched" boolean.
func GetGeoMatchJSON(host string) string {
	result := geoMatchExport{
		GeoSiteTags: make([]string, 0),
		GeoIPTags:   make([]string, 0),
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return marshalGeoMatch(result)
	}

	cfg := globalConfig.Load()
	if cfg == nil {
		return marshalGeoMatch(result)
	}

	if netipAddr, err := netip.ParseAddr(host); err == nil {
		result.ResolvedIP = netipAddr.String()
	} else {
		for _, tag := range cfg.DirectSiteTags {
			router := geoTagRouter("site", cfg.GeoSiteFilePath, tag)
			if router != nil && router.MatchDomain(host) {
				result.GeoSiteTags = append(result.GeoSiteTags, tag)
			}
		}
	}

	ips := make([]netip.Addr, 0, 2)
	if result.ResolvedIP != "" {
		if addr, err := netip.ParseAddr(result.ResolvedIP); err == nil {
			ips = append(ips, addr)
		}
	} else {
		for _, ip := range GetCachedIPs(host) {
			if addr, err := netip.ParseAddr(ip.String()); err == nil {
				ips = append(ips, addr)
			}
		}
		if len(ips) == 0 {
			if router := globalRouter.Load(); router != nil {
				if cached, ok := router.routeIPCache.Load(host); ok {
					if resolved, ok := cached.(routeResolved); ok && time.Now().Before(resolved.expire) {
						for _, ip := range resolved.ips {
							if addr, err := netip.ParseAddr(ip.String()); err == nil {
								ips = append(ips, addr)
							}
						}
					}
				}
			}
		}
		if len(ips) > 0 {
			result.ResolvedIP = ips[0].String()
		}
	}

	if len(ips) > 0 {
		matched := make(map[string]struct{})
		for _, tag := range cfg.DirectIPTags {
			router := geoTagRouter("ip", cfg.GeoIPFilePath, tag)
			if router == nil {
				continue
			}
			for _, ip := range ips {
				if router.MatchNetIP(ip) {
					matched[tag] = struct{}{}
					break
				}
			}
		}
		for tag := range matched {
			result.GeoIPTags = append(result.GeoIPTags, tag)
		}
		sort.Strings(result.GeoIPTags)
	}
	return marshalGeoMatch(result)
}

func marshalGeoMatch(result geoMatchExport) string {
	data, err := json.Marshal(result)
	if err != nil {
		return `{"geosite_tags":[],"geoip_tags":[],"resolved_ip":""}`
	}
	return string(data)
}
