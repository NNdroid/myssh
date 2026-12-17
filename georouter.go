package myssh

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/ahocorasick"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

// 本文件实现 GeoRouter 的运行时判定：域名规则匹配（Full/RootDomain/
// Keyword-AC/Regex 四级）、IP 前缀 Trie 命中、两级缓存（域名判定 / 域名→IP）
// 以及 ShouldDirect 分流入口。规则文件解析见 geo_parse.go，下载见 geo_download.go。

type GeoRouter struct {
	queryCount    atomic.Int64 // 查询数
	cacheHitCount atomic.Int64 // 缓存命中数

	fullDomains map[string]struct{}
	subDomains  map[string]struct{}
	keywordList []string
	keywordAC   *ahocorasick.Matcher
	// cloudflare/ahocorasick 的 Match 内部用实例级 counter 做去重，并发调用
	// 会互踩计数（可能漏掉关键词命中导致误路由），必须串行化。
	keywordMu    sync.Mutex
	regexList    []*regexp.Regexp
	regexGrouped []*regexp.Regexp

	ipTrie            *ipTrie
	domainCache       sync.Map // L1 域名判定缓存（domainCacheEntry）
	routeIPCache      sync.Map // 域名→已解析 IP 缓存（routeResolved），带 TTL
	cacheCount        atomic.Int32
	routeIPCacheCount atomic.Int32

	// ipDecisionCache 是纯 IP 目标的直连判定缓存。UDP 数据面每个包都会进来，
	// 同一个组播 / ULA 地址一秒刷出上百个包时，每条都重跑一遍 Trie 查找
	// 纯属浪费。
	ipDecisionCache      sync.Map // IP 字符串 -> ipDecision，带 TTL
	ipDecisionCacheCount atomic.Int32

	// 分流日志抑制表：目标 -> 上次记录时间。未命中的目标会被反复重试
	// （mDNS 组播每几百毫秒一轮），逐条记录会把日志刷成单一地址的海量重复。
	rateLogTimes sync.Map
	rateLogCount atomic.Int64

	// resolveGroup 对同一域名的并发 DNS 回退解析去重：UDP 数据面每个包
	// 都会走到 ShouldDirect，缓存冷启动窗口内的并发包必须共享一次解析，
	// 否则会形成 DNS 查询风暴。
	resolveGroup singleflight.Group
}

// routeCacheCleanThreshold 是 L1 缓存的后台清理触发阈值：每写入 N 条触发
// 一次只删过期项的清理（非全清，保留热点，无命中率抖动）。
const routeCacheCleanThreshold = 5000

// routeCacheHardMax 是三张判定缓存（domainCache/routeIPCache/ipDecisionCache）
// 的硬上限。阈值触发的清理只删「当时已过期」的条目：对抗性输入（10 分钟 TTL
// 窗口内灌入超过 5000 个不同目标——tproxy/socks5 数据面的目标字符串外部可控）
// 会让每轮清理空手而归，sync.Map 无界增长直至撑爆内存。越过硬上限后按迭代序
// 淘汰到上限以内：TTL 内条目彼此等价，淘汰哪个无关紧要，有界才是关键。
// 硬上限取阈值两倍，正常流量（热点 < 阈值，清理有效）永远够不到。
const routeCacheHardMax = 2 * routeCacheCleanThreshold

// evictToCap 在 m 超过硬上限时按迭代序淘汰到上限以内。sync.Map 无 Size，先
// 统计总量，超限再删掉前 excess 个条目。仅在后台清理里被调用（写入计数越过
// 阈值才触发），代价可忽略。
func evictToCap(m *sync.Map, hardMax int) {
	size := 0
	m.Range(func(_, _ interface{}) bool {
		size++
		return true
	})
	excess := size - hardMax
	if excess <= 0 {
		return
	}
	n := 0
	m.Range(func(k, _ interface{}) bool {
		if n >= excess {
			return false
		}
		m.Delete(k)
		n++
		return true
	})
}

// domainCacheTTL 是域名判定缓存的存活期。过期条目在读取时惰性失效并
// 重算，保证规则语义最终一致。
const domainCacheTTL = 10 * time.Minute

// domainCacheEntry 是 L1 域名判定的缓存值；带 expire 支持惰性过期。
type domainCacheEntry struct {
	matched bool
	expire  time.Time
}

func newGeoRouter() *GeoRouter {
	return &GeoRouter{
		fullDomains: make(map[string]struct{}),
		subDomains:  make(map[string]struct{}),
		keywordList: make([]string, 0),
		regexList:   make([]*regexp.Regexp, 0),
		ipTrie:      newIPTrie(),
	}
}

type RouteResult struct {
	IsDirect bool   `json:"is_direct"`
	DialHost string `json:"dial_host"`
}

// routeIPCacheTTL 域名解析 IP 缓存的存活期。GeoIP 分流依赖 DNS 解析结果，
//
//	域名（而非“直连域名”）命中 IP 直连的 TTL 不能太长，否则 DNS 变更后
//	SOCKS5 客户端会拿到过期解析。
const routeIPCacheTTL = 5 * time.Minute

// routeResolved 缓存已解析的 IP 列表。
type routeResolved struct {
	ips    []net.IP
	expire time.Time
}

// ipDecision 是单个 IP 的直连判定结果。
//
// 判定语义只依赖本路由器自己的 Trie 与 netip 的分类位段，两者在路由器的
// 生命周期内都不变：loadGlobalConfig 每次都是新建 GeoRouter（连同空缓存）
// 再整体原子替换，规则更新不会让缓存过期失效。所以 TTL 在这里纯粹是内存
// 上界，不是正确性手段 —— 缓存过期只是多算一次，不会答错。
type ipDecision struct {
	direct bool
	expire time.Time
}

// ipDecisionCacheTTL 是上面 TTL 的取值。取和 routeIPCacheTTL 同量级，
// 既够把热点地址长期钉在缓存里，又不至于让一次会话积累出无界条目。
const ipDecisionCacheTTL = 10 * time.Minute

// ipDecisionCacheCleanThreshold 与 routeCacheCleanThreshold 同机制：越过阈值
// 就顺手清一次过期项，非全清，保留热点。
const ipDecisionCacheCleanThreshold = 5000

// rateLimitedLogInterval 是分流日志的抑制窗口：同一目标在窗口内只记一次。
const rateLimitedLogInterval = 5 * time.Minute

// rateLimitedLogMaxKeys 是抑制表的容量上限，超出即整体清空重来 —— 清空的代价
// 只是每个目标多记一次，远优于无界增长。
const rateLimitedLogMaxKeys = 4096

// nonProxyable 报告 addr 是否根本无法经代理转发：组播、回环、链路本地与
// 未指定地址。代理端既不能也不会为它们建立会话，请求这类目标只会换回远端
// 拒绝（tun2proxy-udpgw 的 0x20 错误），或在 GeoIP 规则缺失时被误发到上游。
// 因此这里无条件直连，不依赖规则表是否完整。
//
// 刻意**不含** IsPrivate（RFC1918 / fc00::/7，含 ULA fd00::/8）：那部分由
// geoip 的 private 标签负责，而标签集合是用户可配置的（DirectIPTags）。硬编码
// 会把「我从标签里去掉 private、就想让内网走隧道」这种配置静默短路掉。
// 代价是私有段仍要过一遍 MatchNetIP —— 见 ipDecision，判定结果已按目标缓存。
func nonProxyable(addr netip.Addr) bool {
	// 先归一到 4 形态：下列四个 Is* 判定都按存储形态解释，对 4-in-6（::ffff:a.b.c.d）
	// 全部返回 false，会让「回环/组播」这类绝不能走代理的目标漏过直连判定。
	if isIP4Form(addr) {
		a4 := addr.As4()
		addr = netip.AddrFrom4(a4)
	}
	return addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast()
}

// logRateLimited 按目标去重地记录一条分流日志：同一目标在 rateLimitedLogInterval
// 内只记一次。分流判定位于数据面热路径（UDP 每个包都会进来），未命中的目标往往还
// 会被反复重试，逐条记录会把日志刷成单一地址的海量重复、淹没真正的错误。
//
// emit 是惰性回调而不是 (format, args...)：变参形式下 String() 与装箱在**被
// 抑制**时照样发生——而这恰恰是绝大多数情况——等于每个包都白分配好几次。
// 改成闭包后，只有真要落日志时才付出格式化成本。
//
// key 直接用目标字符串，不再拼 "domain:"/"ip:" 前缀：ShouldDirect 里 IP 与
// 域名两条分支互斥（取决于 ParseAddr 是否成功），同一字符串不可能既走 IP 分支
// 又走域名分支，键空间天然不相交，前缀是多余的（还多一次拼接分配）。
func allowRateLimitedLog(times *sync.Map, count *atomic.Int64, key string) bool {
	if count.Load() > rateLimitedLogMaxKeys {
		times.Range(func(k, _ interface{}) bool {
			times.Delete(k)
			return true
		})
		count.Store(0)
	}

	now := time.Now()
	if prev, ok := times.LoadOrStore(key, now); ok {
		if now.Sub(prev.(time.Time)) < rateLimitedLogInterval {
			return false
		}
		times.Store(key, now)
	} else {
		count.Add(1)
	}
	return true
}

func (r *GeoRouter) logRateLimited(key string, emit func()) {
	if allowRateLimitedLog(&r.rateLogTimes, &r.rateLogCount, key) {
		emit()
	}
}

// ShouldDirect 判断目标 host 是否直连。
//
//	先查 GeoSite 域名规则、再查 IP（或解析后）是否 GeoIP 命中，命中则 IsDirect=true，
//
// DialHost 返回实际拨号目标（优先 IP）；否则走代理。
func (r *GeoRouter) ShouldDirect(host string) RouteResult {
	if host == "" {
		return RouteResult{IsDirect: false, DialHost: ""}
	}

	// 使用 Go 1.18+ 的 netip 包解析，比 net.ParseIP 更严格
	if addr, err := netip.ParseAddr(host); err == nil {
		return r.ipDecision(host, addr)
	}

	// 先查 GeoSite (域名规则) 是否直连
	if r.MatchDomain(host) {
		ips := GetCachedIPs(host)
		if len(ips) > 0 {
			r.logRateLimited(host, func() {
				zlog.Debugf("%s [Router] Domain [%s] hit GeoSite -> Using cached IP (%s) for direct routing", TAG, host, ips[0].String())
			})
			return RouteResult{IsDirect: true, DialHost: ips[0].String()}
		}
		r.logRateLimited(host, func() {
			zlog.Debugf("%s [Router] Domain [%s] hit GeoSite -> No cached IP, keeping domain for direct routing", TAG, host)
		})
		return RouteResult{IsDirect: true, DialHost: host}
	}

	// 再查 GeoIP (IP 规则)
	ips := GetCachedIPs(host)
	if len(ips) == 0 {
		// 未命中本地 DNS 缓存，查路由自带的解析结果缓存（缩短 SOCKS5 首包延迟）
		if cached, ok := r.routeIPCache.Load(host); ok {
			rc := cached.(routeResolved)
			if time.Now().Before(rc.expire) {
				ips = rc.ips
			} else {
				r.routeIPCache.Delete(host)
			}
		}
	}
	if len(ips) == 0 {
		// singleflight：UDP 数据面每个包都会进入这里，缓存冷启动窗口内
		// 同一域名的并发包只允许触发一次真实解析，其余共享结果——否则
		// 会形成 DNS 查询风暴（解析自带重试，最坏十几秒）。
		v, err, _ := r.resolveGroup.Do("resolve:"+host, func() (interface{}, error) {
			// 双检：等待解析期间其他调用者可能已经填好缓存。
			if cached, ok := r.routeIPCache.Load(host); ok {
				rc := cached.(routeResolved)
				if time.Now().Before(rc.expire) {
					return rc.ips, nil
				}
			}
			// A/AAAA 两族并行解析：串行查询会让代理路径上每个新连接的
			// 建连延迟接近翻倍（解析本身带重试，最坏可达十几秒）。
			var (
				ip4, ip6    net.IP
				resolveDone sync.WaitGroup
			)
			resolveDone.Add(2)
			go func() {
				defer resolveDone.Done()
				ip4 = ResolveOne(host, dns.TypeA)
			}()
			go func() {
				defer resolveDone.Done()
				ip6 = ResolveOne(host, dns.TypeAAAA)
			}()
			resolveDone.Wait()
			var resolved []net.IP
			if ip4 != nil {
				resolved = append(resolved, ip4)
			}
			if ip6 != nil {
				resolved = append(resolved, ip6)
			}
			// 写缓存（固定 TTL）；写后触发阈值清理
			r.routeIPCache.Store(host, routeResolved{ips: resolved, expire: time.Now().Add(routeIPCacheTTL)})

			// 计数越过阈值触发一次后台清理。这里必须无条件归零：旧实现
			// 用 CompareAndSwap(N, 0)，并发下计数跳过 N 后 CAS 永久失配，
			// 清理从此再也不会触发，缓存无界增长。
			if r.routeIPCacheCount.Add(1) >= routeCacheCleanThreshold {
				r.routeIPCacheCount.Store(0)
				go r.cleanExpiredRouteIPCache()
			}
			return resolved, nil
		})
		if err == nil {
			if got, ok := v.([]net.IP); ok {
				ips = got
			}
		}
	}

	for _, resolvedIP := range ips {
		if r.MatchIP(resolvedIP) {
			r.logRateLimited(host, func() {
				zlog.Debugf("%s [Router] Domain [%s] resolved IP (%s) hit GeoIP -> routing direct", TAG, host, resolvedIP.String())
			})
			return RouteResult{IsDirect: true, DialHost: resolvedIP.String()}
		}
	}

	// 默认走代理 (兜底)
	r.logRateLimited(host, func() {
		zlog.Debugf("%s [Router] Domain [%s] missed all direct rules -> routing proxy", TAG, host)
	})
	return RouteResult{IsDirect: false, DialHost: host}
}

// ipDecision 给出纯 IP 目标的直连判定，同一地址只算一次。
//
// 分支顺序与加缓存之前保持一致：先 MatchNetIP 再 nonProxyable。GeoIP 是
// 权威来源，nonProxyable 只在规则表缺失或空时兜底 —— 反过来的话日志会把
// 一次真实的 GeoIP 命中写成 "non-proxyable"，排障时容易误判根因。
//
// 缓存命中不再打日志：命中意味着判定早已打过一遍，逐包复读同一结论
// 就是把数据面日志刷成噪声。
func (r *GeoRouter) ipDecision(host string, addr netip.Addr) RouteResult {
	if cached, ok := r.ipDecisionCache.Load(host); ok {
		d := cached.(ipDecision)
		if time.Now().Before(d.expire) {
			return RouteResult{IsDirect: d.direct, DialHost: host}
		}
		r.ipDecisionCache.Delete(host)
	}

	var direct bool
	if r.MatchNetIP(addr) {
		direct = true
		r.logRateLimited(host, func() {
			zlog.Debugf("%s [Router] Direct IP access [%s] -> Hit GeoIP, routing direct", TAG, host)
		})
	} else if nonProxyable(addr) {
		direct = true
		r.logRateLimited(host, func() {
			zlog.Debugf("%s [Router] Direct IP access [%s] -> non-proxyable, routing direct", TAG, host)
		})
	} else {
		r.logRateLimited(host, func() {
			zlog.Debugf("%s [Router] Direct IP access [%s] -> Missed GeoIP, routing proxy", TAG, host)
		})
	}

	// LoadOrStore 而不是 Store：冷启动的突发包会同时落到这里。判定只依赖
	// Trie 与 netip 的分类位段，两者在路由器生命周期内不变，所以抢先写入者
	// 与本调用者的结论必然相同（仅 expire 差几个纳秒），直接复用它即可；
	// 只有成功写入的那一个记账，否则同一目标会被计成多次判定。
	stored := ipDecision{direct: direct, expire: time.Now().Add(ipDecisionCacheTTL)}
	if _, loaded := r.ipDecisionCache.LoadOrStore(host, stored); !loaded {
		// 计数越过阈值触发一次后台清理。这里必须无条件归零：旧实现用
		// CAS(N, 0)，并发下计数跳过 N 后 CAS 永久失配，清理从此再也不会
		// 触发，缓存无界增长。
		if r.ipDecisionCacheCount.Add(1) >= ipDecisionCacheCleanThreshold {
			r.ipDecisionCacheCount.Store(0)
			go r.cleanExpiredIPDecisionCache()
		}
	}

	return RouteResult{IsDirect: direct, DialHost: host}
}

// cleanExpiredIPDecisionCache 后台清理过期条目，只删不加；超硬上限时按迭代序
// 淘汰（见 routeCacheHardMax）。
func (r *GeoRouter) cleanExpiredIPDecisionCache() {
	now := time.Now()
	r.ipDecisionCache.Range(func(k, v interface{}) bool {
		if now.After(v.(ipDecision).expire) {
			r.ipDecisionCache.Delete(k)
		}
		return true
	})
	evictToCap(&r.ipDecisionCache, routeCacheHardMax)
}

// MatchDomain 匹配域名 - 先查缓存
func (r *GeoRouter) MatchDomain(domain string) bool {
	domain = strings.ToLower(domain)

	// 先查 L1 缓存 (O(1) 命中)
	// 对高频 App / 系统域名，命中率高。
	if val, ok := r.domainCache.Load(domain); ok {
		entry := val.(domainCacheEntry)
		if time.Now().Before(entry.expire) {
			r.cacheHitCount.Add(1)
			r.queryCount.Add(1)
			return entry.matched
		}
		// 过期条目惰性删除，下面重算并写回。
		r.domainCache.Delete(domain)
	}

	r.queryCount.Add(1)
	matched := r.doMatchDomain(domain)

	r.domainCache.Store(domain, domainCacheEntry{matched: matched, expire: time.Now().Add(domainCacheTTL)})

	// 计数越过阈值触发一次后台清理。必须无条件归零：旧实现用
	// CompareAndSwap(N, 0)，并发下计数跳过 N 后 CAS 永久失配，清理从此
	// 再也不触发，缓存无界增长。清理只删过期项，不做全清——全清会把
	// 热点域名一并清掉，造成周期性的命中率归零与 AC/正则匹配尖刺。
	if r.cacheCount.Add(1) >= routeCacheCleanThreshold {
		r.cacheCount.Store(0)
		go r.cleanExpiredDomainCache()
	}

	return matched
}

// cleanExpiredDomainCache 删除 domainCache 中已过期的条目；超硬上限时按迭代序
// 淘汰（见 routeCacheHardMax）。
func (r *GeoRouter) cleanExpiredDomainCache() {
	now := time.Now()
	r.domainCache.Range(func(key, value interface{}) bool {
		if e, ok := value.(domainCacheEntry); ok && now.After(e.expire) {
			r.domainCache.Delete(key)
		}
		return true
	})
	evictToCap(&r.domainCache, routeCacheHardMax)
}

// cleanExpiredRouteIPCache 删除 routeIPCache 中已过期的条目；超硬上限时按迭代
// 序淘汰（见 routeCacheHardMax）。
func (r *GeoRouter) cleanExpiredRouteIPCache() {
	now := time.Now()
	r.routeIPCache.Range(func(key, value interface{}) bool {
		if rc, ok := value.(routeResolved); ok && now.After(rc.expire) {
			r.routeIPCache.Delete(key)
		}
		return true
	})
	evictToCap(&r.routeIPCache, routeCacheHardMax)
}

// ResetCacheAndStats 重置 L1 各级缓存与统计
func (r *GeoRouter) ResetCacheAndStats() {
	r.domainCache.Range(func(key, value interface{}) bool {
		r.domainCache.Delete(key)
		return true
	})
	r.routeIPCache.Range(func(key, value interface{}) bool {
		r.routeIPCache.Delete(key)
		return true
	})
	r.ipDecisionCache.Range(func(key, value interface{}) bool {
		r.ipDecisionCache.Delete(key)
		return true
	})
	r.cacheCount.Store(0)
	r.routeIPCacheCount.Store(0)
	r.ipDecisionCacheCount.Store(0)
	r.queryCount.Store(0)
	r.cacheHitCount.Store(0)
	zlog.Infof("%s [Router] ♻️ Route cache and query stats manually reset", TAG)
}

// getStats 返回查询统计：(查询数, 命中数)，供 gomobile 导出
func (r *GeoRouter) getStats() (int64, int64) {
	return r.queryCount.Load(), r.cacheHitCount.Load()
}

func (r *GeoRouter) doMatchDomain(domain string) bool {

	// Full 精确匹配
	if _, ok := r.fullDomains[domain]; ok {
		return true
	}

	// Domain 后缀匹配 (逐级上溯：a.b.c -> b.c -> c)
	sub := domain
	for {
		if _, ok := r.subDomains[sub]; ok {
			return true
		}
		idx := strings.IndexByte(sub, '.')
		if idx < 0 {
			break
		}
		sub = sub[idx+1:]
	}

	// Keyword 关键词匹配 (借助 AC 自动机 O(1) 匹配)
	if r.keywordAC != nil {
		// Match 非 concurrent-safe（内部 counter 去重），命中数可能为 0 条
		// 串行调用以规避 Match 的非并发安全实现；只发生在 L1 缓存未命中时。
		r.keywordMu.Lock()
		hits := r.keywordAC.Match([]byte(domain))
		r.keywordMu.Unlock()
		if len(hits) > 0 {
			return true
		}
	} else {
		// 降级线性扫描
		for _, kw := range r.keywordList {
			if strings.Contains(domain, kw) {
				return true
			}
		}
	}

	// 正则匹配 (分组后)
	if len(r.regexGrouped) > 0 {
		for _, re := range r.regexGrouped {
			if re.MatchString(domain) {
				return true
			}
		}
	} else {
		// 未分组时逐条匹配 (combine 失败兜底)
		for _, re := range r.regexList {
			if re.MatchString(domain) {
				return true
			}
		}
	}

	return false
}

func (r *GeoRouter) MatchIP(ip net.IP) bool {
	return r.ipTrie.Contains(ip)
}

// MatchNetIP 匹配 netip.Addr 类型的 IP
func (r *GeoRouter) MatchNetIP(addr netip.Addr) bool {
	// 必须同时覆盖 4-in-6（::ffff:a.b.c.d）：只看 Is4() 会让映射形态落到 v6 分支，
	// 而 geoip 的 v4 前缀只进 v4Root——同一条 10.0.0.0/8 规则在纯 v4 形态命中、
	// 在映射形态静默放行去走代理。
	if isIP4Form(addr) {
		a4 := addr.As4()
		return r.ipTrie.ContainsBytes(a4[:], true)
	}
	a16 := addr.As16()
	return r.ipTrie.ContainsBytes(a16[:], false)
}

// isIP4Form 覆盖纯 v4 与 4-in-6 两种存储形态（As4() 对两者都可用，但它返回 [4]byte，
// 零值无法用来判断，所以形态判断要走 Is4/Is4In6）。
func isIP4Form(a netip.Addr) bool {
	return a.Is4() || a.Is4In6()
}
